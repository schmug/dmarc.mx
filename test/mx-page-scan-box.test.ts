import { expect, it } from "vitest";
import { MX_PROVIDERS } from "../src/data/mx-providers.js";
import { renderMxProviderPage } from "../src/views/mx.js";

it("lets readers scan their own domain from every provider page", () => {
  for (const { slug } of MX_PROVIDERS) {
    const html = renderMxProviderPage(slug) ?? "";
    expect(html.match(/<form action="\/check"/g), slug).toHaveLength(1);
    expect(html, slug).toContain('name="domain"');
  }
});
