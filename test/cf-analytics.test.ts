import { beforeEach, describe, expect, it, vi } from "vitest";
import { app } from "../src/index.js";
import { _memoryStore } from "../src/rate-limit.js";

vi.mock("../src/dns/client.js", () => ({
  queryTxt: vi.fn().mockResolvedValue(null),
  queryMx: vi.fn().mockResolvedValue(null),
}));

beforeEach(() => {
  _memoryStore.clear();
});

// Cloudflare adds the Web Analytics beacon at the edge, so the app controls it
// only through headers.
describe("Cloudflare Web Analytics", () => {
  it.each(["/", "/pricing", "/learn/dmarc", "/check?domain=example.com"])(
    "lets the edge add its beacon on %s and adds none itself",
    async (path) => {
      const res = await app.request(path);
      expect(res.headers.get("cache-control")).not.toContain("no-transform");
      expect(res.headers.get("content-security-policy")).toContain(
        "connect-src 'self';",
      );
      expect(await res.text()).not.toContain("data-cf-beacon");
    },
  );

  it("keeps the edge beacon off private pages", async () => {
    const res = await app.request("/alerts/unsubscribe");
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(res.headers.get("cache-control")).toContain("no-transform");
  });
});
