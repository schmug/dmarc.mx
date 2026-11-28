// One structured log line per /auth/login and /auth/callback request, read
// back from Workers Logs to measure sign-in completion without Sentry.
// No IPs, emails, codes or state values: only coarse, non-identifying facts.

export interface AuthFunnelInput {
  path: string;
  status: number;
  location: string | null;
  userAgent: string | null;
  referer: string | null;
  prompt: string | null;
  hasStateCookie: boolean;
  hasStateQuery: boolean;
}

export interface AuthFunnelEvent {
  event: "auth_funnel";
  step: "login" | "callback";
  outcome: string;
  status: number;
  bot: boolean;
  from: string;
  monitor_intent: boolean;
  state_cookie: boolean;
  state_query: boolean;
}

const BOT_UA =
  /bot|crawl|spider|slurp|preview|fetch|python|curl|wget|go-http|headless|httpclient|scrapy|java\/|libwww|axios|node-fetch|early hints/i;

export function isBotUserAgent(ua: string | null): boolean {
  return !ua || BOT_UA.test(ua);
}

function refererSource(referer: string | null): string {
  if (!referer) return "none";
  try {
    const url = new URL(referer);
    if (url.hostname === "dmarc.mx" || url.hostname.endsWith(".dmarc.mx")) {
      return url.pathname.split("/").slice(0, 2).join("/") || "/";
    }
    return "external";
  } catch {
    return "invalid";
  }
}

function outcomeFor(
  step: "login" | "callback",
  status: number,
  location: string | null,
): string {
  if (status >= 500) return "error";
  if (step === "login")
    return status === 302 ? "redirected" : `status_${status}`;
  if (status === 302 && location?.startsWith("/dashboard")) return "completed";
  if (status === 400) return "rejected";
  if (status === 403) return "forbidden";
  return `status_${status}`;
}

export function authFunnelEvent(
  input: AuthFunnelInput,
): AuthFunnelEvent | null {
  const step =
    input.path === "/auth/login"
      ? "login"
      : input.path === "/auth/callback"
        ? "callback"
        : null;
  if (!step) return null;
  return {
    event: "auth_funnel",
    step,
    outcome: outcomeFor(step, input.status, input.location),
    status: input.status,
    bot: isBotUserAgent(input.userAgent),
    from: refererSource(input.referer),
    monitor_intent: input.prompt?.startsWith("monitor:") ?? false,
    state_cookie: input.hasStateCookie,
    state_query: input.hasStateQuery,
  };
}
