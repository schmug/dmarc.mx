import { describe, expect, it } from "vitest";
import { authFunnelEvent } from "../src/shared/auth-funnel.js";

const base = {
  status: 302,
  location: null,
  userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
  referer: "https://dmarc.mx/check?domain=example.com",
  prompt: null,
  hasStateCookie: false,
  hasStateQuery: false,
};

describe("authFunnelEvent", () => {
  it("records a login redirect from a report page with monitor intent", () => {
    const e = authFunnelEvent({
      ...base,
      path: "/auth/login",
      prompt: "monitor:example.com",
    });
    expect(e).toMatchObject({
      step: "login",
      outcome: "redirected",
      bot: false,
      from: "/check",
      monitor_intent: true,
    });
  });

  it("classifies callback outcomes", () => {
    const cb = {
      ...base,
      path: "/auth/callback",
      hasStateCookie: true,
      hasStateQuery: true,
    };
    expect(authFunnelEvent({ ...cb, location: "/dashboard" })?.outcome).toBe(
      "completed",
    );
    expect(
      authFunnelEvent({ ...cb, location: "/dashboard/domain/add?domain=x.com" })
        ?.outcome,
    ).toBe("completed");
    expect(
      authFunnelEvent({ ...cb, status: 400, hasStateCookie: false }),
    ).toMatchObject({ outcome: "rejected", state_cookie: false });
    expect(authFunnelEvent({ ...cb, status: 500 })?.outcome).toBe("error");
  });

  it("flags bots and keeps external referrers coarse", () => {
    const e = authFunnelEvent({
      ...base,
      path: "/auth/login",
      userAgent: "Googlebot/2.1",
      referer: "https://news.example.org/a?b=c",
    });
    expect(e).toMatchObject({ bot: true, from: "external" });
    expect(
      authFunnelEvent({ ...base, path: "/auth/login", userAgent: null })?.bot,
    ).toBe(true);
  });

  it("ignores other auth paths", () => {
    expect(authFunnelEvent({ ...base, path: "/auth/logout" })).toBeNull();
  });
});
