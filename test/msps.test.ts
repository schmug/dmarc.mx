import { describe, expect, it } from "vitest";
import { app } from "../src/index.js";

describe("/for/msps", () => {
  it("states the domain cap, the price and what Pro does not do", async () => {
    const res = await app.request("/for/msps");
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain("up to 25 client domains");
    expect(html).toContain("$9/mo");
    expect(html).toContain("RUA");
    expect(html).toContain('href="/dashboard/billing/subscribe"');
  });

  it("is in the sitemap and linked from pricing", async () => {
    const sitemap = await (await app.request("/sitemap.xml")).text();
    expect(sitemap).toContain("<loc>https://dmarc.mx/for/msps</loc>");
    const pricing = await (await app.request("/pricing")).text();
    expect(pricing).toContain('href="/for/msps"');
  });
});
