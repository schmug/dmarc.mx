import * as Sentry from "@sentry/cloudflare";
import { Hono } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { decodeJwt } from "jose";
import { createDomain } from "../db/domains.js";
import {
  createUser,
  getUserByEmail,
  getUserById,
  setWorkosUserId,
  workosIdFor,
} from "../db/users.js";
import { normalizeDomain } from "../shared/domain.js";
import { renderSignInRetryPage } from "../views/auth.js";
import { monitorLoginUrl } from "../views/components.js";
import { createReauthProof } from "./reauth.js";
import {
  clearSessionAndRedirect,
  createSessionToken,
  validateSessionToken,
} from "./session.js";
import { revokeWorkosSession } from "./workos.js";

export const authRoutes = new Hono();

// "Monitor <domain>" CTAs link to /auth/login?prompt=monitor:<domain>. Carry
// the domain across the WorkOS round-trip so the callback can land the user
// on a prefilled add-domain form instead of dropping what they asked for.
const MONITOR_INTENT_COOKIE = "monitor_intent";

// Covers a first-time sign-up: the form, the emailed code, and a detour to
// the inbox. The previous 10 minutes stranded slower sign-ups at the callback.
const AUTH_FLOW_MAX_AGE = 30 * 60;

// The token comes straight from WorkOS over TLS, so it is read, not verified.
function workosSessionId(accessToken: string | undefined): string | undefined {
  if (!accessToken) return undefined;
  try {
    const { sid } = decodeJwt(accessToken);
    return typeof sid === "string" ? sid : undefined;
  } catch {
    return undefined;
  }
}

function monitorIntentFrom(prompt: string | undefined): string | null {
  if (!prompt?.startsWith("monitor:")) return null;
  return normalizeDomain(prompt.slice("monitor:".length));
}

authRoutes.get("/login", (c) => {
  const env = c.env as {
    WORKOS_CLIENT_ID: string;
    WORKOS_REDIRECT_URI: string;
  };
  const state = crypto.randomUUID();
  setCookie(c, "oauth_state", state, {
    httpOnly: true,
    secure: true,
    sameSite: "Lax",
    path: "/",
    maxAge: AUTH_FLOW_MAX_AGE,
  });
  const params = new URLSearchParams({
    client_id: env.WORKOS_CLIENT_ID,
    redirect_uri: env.WORKOS_REDIRECT_URI,
    response_type: "code",
    provider: "authkit",
    state,
  });
  const intent = monitorIntentFrom(c.req.query("prompt"));
  if (intent) {
    setCookie(c, MONITOR_INTENT_COOKIE, intent, {
      httpOnly: true,
      secure: true,
      sameSite: "Lax",
      path: "/",
      maxAge: AUTH_FLOW_MAX_AGE,
    });
    // Visitors arriving from a report are almost always new.
    params.set("screen_hint", "sign-up");
  }
  return c.redirect(
    `https://api.workos.com/user_management/authorize?${params}`,
  );
});

authRoutes.get("/callback", async (c) => {
  const code = c.req.query("code");
  if (!code) {
    return c.text("Missing authorization code", 400);
  }

  const queryState = c.req.query("state");
  const cookieState = getCookie(c, "oauth_state");

  if (!queryState || !cookieState || queryState !== cookieState) {
    Sentry.captureMessage("auth callback state check failed", {
      level: "warning",
      tags: {
        reason: !cookieState
          ? "cookie_missing"
          : !queryState
            ? "query_missing"
            : "mismatch",
      },
    });
    const intent = normalizeDomain(getCookie(c, MONITOR_INTENT_COOKIE) ?? "");
    const retryUrl = intent ? monitorLoginUrl(intent) : "/auth/login";
    return c.html(renderSignInRetryPage(retryUrl), 400);
  }

  // Clear the state cookie after successful validation
  deleteCookie(c, "oauth_state", { path: "/" });

  const env = c.env as {
    WORKOS_CLIENT_ID: string;
    WORKOS_CLIENT_SECRET: string;
    SESSION_SECRET: string;
    DB: D1Database;
  };

  // Exchange code for user info
  const tokenRes = await fetch(
    "https://api.workos.com/user_management/authenticate",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        code,
        client_id: env.WORKOS_CLIENT_ID,
        client_secret: env.WORKOS_CLIENT_SECRET,
        grant_type: "authorization_code",
      }),
    },
  );

  if (!tokenRes.ok) {
    return c.text("Authentication failed", 401);
  }

  const data = (await tokenRes.json()) as {
    user: { id: string; email: string; email_verified?: boolean };
    access_token?: string;
  };
  const { id, email } = data.user;
  const emailVerified = data.user.email_verified === true;

  // Step-up re-auth branch for account deletion (issue #550). The state was
  // minted as `delete:<nonce>` by POST /dashboard/account/delete/reauth and has
  // already passed the oauth_state CSRF match above. We do NOT create or
  // refresh a session here — we only mint a short-lived, subject-bound deletion
  // proof, and only when the freshly re-authenticated identity matches the
  // current session subject (so a forced login into a *different* WorkOS
  // account can't yield a proof for this session).
  if (queryState.startsWith("delete:")) {
    const sessionToken = getCookie(c, "session");
    const sessionPayload = sessionToken
      ? await validateSessionToken(sessionToken, env.SESSION_SECRET)
      : null;
    // Compare against the session user's stored WorkOS id (differs from
    // users.id after a WorkOS environment cutover, #913).
    const sessionUser = sessionPayload
      ? await getUserById(env.DB, sessionPayload.sub)
      : null;
    const expectedWorkosId = sessionUser
      ? workosIdFor(sessionUser)
      : sessionPayload?.sub;
    // A user still signed in from before a WorkOS cutover re-authenticates
    // with a new id; accept it only for the same, verified email.
    const movedEnvironment =
      sessionUser !== null &&
      emailVerified &&
      sessionUser.email.toLowerCase() === email.toLowerCase();
    if (!sessionPayload || (expectedWorkosId !== id && !movedEnvironment)) {
      return c.redirect("/dashboard/settings");
    }
    if (sessionUser && expectedWorkosId !== id) {
      try {
        await setWorkosUserId(env.DB, sessionUser.id, id);
      } catch (err) {
        // Without the new id, deletion would miss this WorkOS identity.
        console.warn("workos_user_id update failed", err);
        return c.redirect("/dashboard/settings");
      }
    }
    const proof = await createReauthProof(
      sessionPayload.sub,
      env.SESSION_SECRET,
    );
    setCookie(c, "delete_proof", proof, {
      httpOnly: true,
      secure: true,
      sameSite: "Lax",
      path: "/",
      maxAge: 10 * 60, // 10 minutes — matches the proof TTL
    });
    return c.redirect("/dashboard/account/delete");
  }

  // Create or find user (handle race condition on duplicate signups)
  let user = await getUserByEmail(env.DB, email);
  if (!user) {
    try {
      await createUser(env.DB, { id, email });
      // Auto-provision free domain from email
      const emailDomain = email.split("@")[1];
      await createDomain(env.DB, {
        userId: id,
        domain: emailDomain,
        isFree: true,
      });
    } catch {
      // Unique constraint violation — user was created by a concurrent request
    }
    user = await getUserByEmail(env.DB, email);
    if (!user) {
      return c.text("Account creation failed", 500);
    }
  }

  // A different WorkOS identity claiming an existing account's email (e.g.
  // after a WorkOS environment cutover) is linked only once WorkOS has
  // verified the address; otherwise anyone could register it and take over.
  if (workosIdFor(user) !== id && !emailVerified) {
    return c.text("Please verify your email address, then sign in again.", 403);
  }

  // Keep the stored WorkOS id current (cutover to a new WorkOS environment).
  if (user.workos_user_id !== id) {
    try {
      await setWorkosUserId(env.DB, user.id, id);
    } catch (err) {
      // Never block login on this (e.g. unique-index clash); deletion falls
      // back to the previously stored id.
      console.warn("workos_user_id update failed", err);
    }
  }

  // Create session
  const token = await createSessionToken(
    {
      sub: user.id,
      email: user.email,
      sid: workosSessionId(data.access_token),
    },
    env.SESSION_SECRET,
  );

  setCookie(c, "session", token, {
    httpOnly: true,
    secure: true,
    sameSite: "Lax",
    path: "/",
    maxAge: 7 * 24 * 60 * 60, // 7 days
  });

  const intent = normalizeDomain(getCookie(c, MONITOR_INTENT_COOKIE));
  if (intent) {
    deleteCookie(c, MONITOR_INTENT_COOKIE, { path: "/" });
    if (intent !== email.split("@")[1]?.toLowerCase()) {
      return c.redirect(
        `/dashboard/domain/add?domain=${encodeURIComponent(intent)}`,
      );
    }
  }
  return c.redirect("/dashboard");
});

authRoutes.get("/logout", (c) => c.text("Method Not Allowed", 405));

authRoutes.post("/logout", async (c) => {
  const env = c.env as { SESSION_SECRET: string; WORKOS_API_KEY?: string };
  const token = getCookie(c, "session");
  const session = token
    ? await validateSessionToken(token, env.SESSION_SECRET)
    : null;
  if (session?.sid && env.WORKOS_API_KEY) {
    try {
      await revokeWorkosSession(env.WORKOS_API_KEY, session.sid);
    } catch (err) {
      // The local session still ends; WorkOS being down must not block logout.
      Sentry.captureException(err);
    }
  }
  return clearSessionAndRedirect(c);
});
