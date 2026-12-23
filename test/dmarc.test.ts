import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../src/dns/client.js", () => ({
  queryTxt: vi.fn(),
  queryMx: vi.fn(),
  DnsLookupError: class DnsLookupError extends Error {
    code: string;
    constructor(code: string, message: string) {
      super(message);
      this.name = "DnsLookupError";
      this.code = code;
    }
  },
}));

import {
  analyzeDmarc,
  MAX_REPORT_AUTH_LOOKUPS,
} from "../src/analyzers/dmarc.js";
import { DnsLookupError, queryTxt } from "../src/dns/client.js";

const mockQueryTxt = vi.mocked(queryTxt);

beforeEach(() => {
  vi.resetAllMocks();
});

describe("analyzeDmarc — external rua/ruf authorization", () => {
  it("does not warn when rua points to the same domain", async () => {
    // First call: _dmarc.mydomain.com
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:reports@mydomain.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:reports@mydomain.com",
    });
    // No second call expected (same domain)

    const result = await analyzeDmarc("mydomain.com");
    expect(mockQueryTxt).toHaveBeenCalledTimes(1);
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("authorized"),
      ),
    ).toBe(false);
  });

  it("warns when rua points to external domain and authorization record is absent", async () => {
    // First call: _dmarc.mydomain.com
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:reports@example.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:reports@example.com",
    });
    // Second call: mydomain.com._report._dmarc.example.com → null (absent)
    mockQueryTxt.mockResolvedValueOnce(null);

    const result = await analyzeDmarc("mydomain.com");
    expect(mockQueryTxt).toHaveBeenCalledTimes(2);
    // The trailing `undefined` is the optional per-scan ScanBudget, which is
    // unset when an analyzer is unit-tested in isolation.
    expect(mockQueryTxt).toHaveBeenNthCalledWith(
      2,
      "mydomain.com._report._dmarc.example.com",
      undefined,
    );
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("rua") &&
          v.message.includes("example.com"),
      ),
    ).toBe(true);
  });

  it("does not warn when rua points to external domain and authorization record exists", async () => {
    // First call: _dmarc.mydomain.com
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:reports@example.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:reports@example.com",
    });
    // Second call: mydomain.com._report._dmarc.example.com → valid auth record
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1"],
      raw: "v=DMARC1",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(mockQueryTxt).toHaveBeenCalledTimes(2);
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("rua") &&
          v.message.includes("authorized"),
      ),
    ).toBe(false);
  });

  it("strips a RFC 7489 §6.2 size limit suffix (!10m) before extracting the reporting domain", async () => {
    // First call: _dmarc.mydomain.com
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:reports@example.net!10m"],
      raw: "v=DMARC1; p=reject; rua=mailto:reports@example.net!10m",
    });
    // Second call: mydomain.com._report._dmarc.example.net → valid auth record
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1"],
      raw: "v=DMARC1",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(mockQueryTxt).toHaveBeenCalledTimes(2);
    expect(mockQueryTxt).toHaveBeenNthCalledWith(
      2,
      "mydomain.com._report._dmarc.example.net",
      undefined,
    );
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("rua") &&
          v.message.includes("authorized"),
      ),
    ).toBe(false);
  });

  it("warns instead of throwing when external authorization lookup fails with DnsLookupError", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:reports@example.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:reports@example.com",
    });
    mockQueryTxt.mockRejectedValueOnce(
      new DnsLookupError("ESERVFAIL", "DNS server failure (SERVFAIL)"),
    );

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("authorization lookup") &&
          v.message.includes("ESERVFAIL"),
      ),
    ).toBe(true);
  });

  it("does not warn when the external authorization record is exactly v=DMARC1", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:reports@example.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:reports@example.com",
    });
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1"],
      raw: "v=DMARC1",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("rua") &&
          v.message.includes("authorized"),
      ),
    ).toBe(false);
  });

  it("warns when the external authorization record is a v=DMARC10 look-alike, not an exact v=DMARC1 match", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:reports@example.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:reports@example.com",
    });
    // Not a valid DMARC record — "v=DMARC10" only shares a prefix with
    // "v=DMARC1" and must not be treated as authorizing the report.
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC10; p=reject"],
      raw: "v=DMARC10; p=reject",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("rua") &&
          v.message.includes("example.com") &&
          v.message.includes("not authorized"),
      ),
    ).toBe(true);
  });

  it("warns when the authorization name resolves to unrelated TXT content", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:reports@example.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:reports@example.com",
    });
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["google-site-verification=abc123"],
      raw: "google-site-verification=abc123",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("rua") &&
          v.message.includes("example.com") &&
          v.message.includes("not authorized"),
      ),
    ).toBe(true);
  });

  it("warns when ruf points to external domain and authorization record is absent", async () => {
    // First call: _dmarc.mydomain.com
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=DMARC1; p=reject; rua=mailto:rua@mydomain.com; ruf=mailto:forensic@thirdparty.com",
      ],
      raw: "v=DMARC1; p=reject; rua=mailto:rua@mydomain.com; ruf=mailto:forensic@thirdparty.com",
    });
    // Second call: rua same domain — skipped, so next is ruf auth check
    // mydomain.com._report._dmarc.thirdparty.com → null
    mockQueryTxt.mockResolvedValueOnce(null);

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("ruf") &&
          v.message.includes("thirdparty.com"),
      ),
    ).toBe(true);
  });
});

describe("analyzeDmarc — external report-authorization lookup cap", () => {
  it("caps external report-authorization lookups at MAX_REPORT_AUTH_LOOKUPS and warns", async () => {
    expect(MAX_REPORT_AUTH_LOOKUPS).toBe(10);

    // Attacker-controlled _dmarc record stuffed with 100 distinct external
    // reporting domains. Without a cap each becomes a serial outbound DNS
    // lookup, charged against one rate-limit token (GHSA-vcw3-wvwx-6fg5).
    const ruaUris = Array.from(
      { length: 100 },
      (_, i) => `mailto:reports@ext${i}.example`,
    ).join(",");
    const record = `v=DMARC1; p=reject; rua=${ruaUris}`;
    mockQueryTxt.mockResolvedValueOnce({ entries: [record], raw: record });
    // Every external authorization lookup resolves to "absent".
    mockQueryTxt.mockResolvedValue(null);

    const result = await analyzeDmarc("mydomain.com");

    // 1 call for the _dmarc record itself + at most MAX external auth lookups.
    expect(mockQueryTxt.mock.calls.length).toBeLessThanOrEqual(
      MAX_REPORT_AUTH_LOOKUPS + 1,
    );
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("not verified"),
      ),
    ).toBe(true);
  });

  it("shares the cap across rua and ruf combined", async () => {
    // 6 external rua + 6 external ruf = 12 external destinations; the shared
    // cap of 10 bounds the total at 10 external lookups, one warn.
    const ruaUris = Array.from(
      { length: 6 },
      (_, i) => `mailto:agg@rua${i}.example`,
    ).join(",");
    const rufUris = Array.from(
      { length: 6 },
      (_, i) => `mailto:fbl@ruf${i}.example`,
    ).join(",");
    const record = `v=DMARC1; p=reject; rua=${ruaUris}; ruf=${rufUris}`;
    mockQueryTxt.mockResolvedValueOnce({ entries: [record], raw: record });
    mockQueryTxt.mockResolvedValue(null);

    const result = await analyzeDmarc("mydomain.com");

    expect(mockQueryTxt.mock.calls.length).toBeLessThanOrEqual(
      MAX_REPORT_AUTH_LOOKUPS + 1,
    );
    const capWarnings = result.validations.filter(
      (v) => v.status === "warn" && v.message.includes("not verified"),
    );
    expect(capWarnings).toHaveLength(1);
  });

  it("does not warn or change results for a record within the cap", async () => {
    // Two external reporting domains — well under the cap, fully analyzed.
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=DMARC1; p=reject; rua=mailto:a@one.example,mailto:b@two.example",
      ],
      raw: "v=DMARC1; p=reject; rua=mailto:a@one.example,mailto:b@two.example",
    });
    mockQueryTxt.mockResolvedValue({ entries: ["v=DMARC1"], raw: "v=DMARC1" });

    const result = await analyzeDmarc("mydomain.com");

    // 1 record lookup + 2 external auth lookups, no cap warning.
    expect(mockQueryTxt).toHaveBeenCalledTimes(3);
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("not verified"),
      ),
    ).toBe(false);
  });
});

describe("analyzeDmarc — pct warnings", () => {
  it("warns specifically when pct=0", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=0"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=0",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("pct=0") &&
          v.message.includes("no messages"),
      ),
    ).toBe(true);
  });

  it("warns when pct is between 1 and 99", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=50"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=50",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("pct=50") &&
          v.message.includes("50%"),
      ),
    ).toBe(true);
  });

  it("does not warn when pct=100", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=100"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=100",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("pct"),
      ),
    ).toBe(false);
  });

  it("does not warn when pct is absent (default is full enforcement)", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("pct"),
      ),
    ).toBe(false);
  });

  it("warns with the invalid-percentage message when pct is non-numeric", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=oops"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=oops",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message ===
            "pct=oops is not a valid percentage (0-100); receivers will treat it as 100",
      ),
    ).toBe(true);
  });

  it("warns with the invalid-percentage message when pct has trailing junk", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=50junk"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=50junk",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message ===
            "pct=50junk is not a valid percentage (0-100); receivers will treat it as 100",
      ),
    ).toBe(true);
  });

  it("warns with the invalid-percentage message when pct is negative", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=-5"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=-5",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message ===
            "pct=-5 is not a valid percentage (0-100); receivers will treat it as 100",
      ),
    ).toBe(true);
  });

  it("warns with the invalid-percentage message when pct is above 100", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=150"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com; pct=150",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message ===
            "pct=150 is not a valid percentage (0-100); receivers will treat it as 100",
      ),
    ).toBe(true);
  });
});

describe("analyzeDmarc — ri warnings (#837)", () => {
  it("does not warn when ri=3600", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com; ri=3600"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com; ri=3600",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("ri="),
      ),
    ).toBe(false);
  });

  it("does not warn when ri is absent (default is 86400)", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("ri="),
      ),
    ).toBe(false);
  });

  it("warns with the invalid-interval message when ri is non-numeric", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com; ri=oops"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com; ri=oops",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message ===
            "ri=oops is not a valid reporting interval — RFC 7489 §6.3 requires a whole positive integer of seconds (default 86400)",
      ),
    ).toBe(true);
  });

  it("warns when ri=0", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com; ri=0"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com; ri=0",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message ===
            "ri=0 is not a valid reporting interval — RFC 7489 §6.3 requires a whole positive integer of seconds (default 86400)",
      ),
    ).toBe(true);
  });

  it("warns when ri is negative", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com; ri=-5"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com; ri=-5",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message ===
            "ri=-5 is not a valid reporting interval — RFC 7489 §6.3 requires a whole positive integer of seconds (default 86400)",
      ),
    ).toBe(true);
  });
});

describe("analyzeDmarc — p=none learn link (#524)", () => {
  it("links the p=none finding to the DMARC learn page", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=none; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=none; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    const pNone = result.validations.find(
      (v) => v.status === "fail" && v.message.includes("Policy is set to none"),
    );
    expect(pNone).toBeDefined();
    expect(pNone?.learnAnchor).toBe("/learn/dmarc#p-none");
  });

  it("does not set learnAnchor on p=reject", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    const reject = result.validations.find((v) =>
      v.message.includes("Policy is set to reject"),
    );
    expect(reject).toBeDefined();
    expect(reject?.learnAnchor).toBeUndefined();
  });
});

describe("analyzeDmarc — sp=none weakness", () => {
  it("warns when sp=none overrides p=reject", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; sp=none; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; sp=none; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("sp=none") &&
          v.message.includes("subdomains"),
      ),
    ).toBe(true);
  });

  it("warns when sp=none overrides p=quarantine", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=quarantine; sp=none; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=quarantine; sp=none; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("sp=none") &&
          v.message.includes("subdomains"),
      ),
    ).toBe(true);
  });

  it("does not warn for sp=none when p=none (parent already weak)", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=none; sp=none; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=none; sp=none; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    // Should not have the sp=none override warning
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("sp=none") &&
          v.message.includes("subdomains"),
      ),
    ).toBe(false);
  });

  it("does not warn when sp=quarantine (not a weakening)", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; sp=quarantine; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; sp=quarantine; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("sp=none") &&
          v.message.includes("subdomains"),
      ),
    ).toBe(false);
  });
});

describe("analyzeDmarc — multiple records", () => {
  it("fails with permerror when more than one DMARC record is published (RFC 7489 §6.6.3)", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject", "v=DMARC1; p=none"],
      raw: "v=DMARC1; p=reject",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" && v.message.includes("Multiple DMARC records"),
      ),
    ).toBe(true);
  });

  it("does not flag multiple-record permerror for a single record", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some((v) =>
        v.message.includes("Multiple DMARC records"),
      ),
    ).toBe(false);
  });

  it.each(["v=DMARC10; p=none", "v=DMARC1FOO"])(
    "ignores the look-alike entry %s when counting and picking the record (#812)",
    async (lookAlike) => {
      mockQueryTxt.mockResolvedValueOnce({
        entries: [lookAlike, "v=DMARC1; p=reject"],
        raw: lookAlike,
      });

      const result = await analyzeDmarc("mydomain.com");
      expect(result.record).toBe("v=DMARC1; p=reject");
      expect(
        result.validations.some((v) =>
          v.message.includes("Multiple DMARC records"),
        ),
      ).toBe(false);
    },
  );
});

describe("analyzeDmarc — duplicate tags (#819)", () => {
  it("fails on a duplicate p= tag", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=none; p=reject"],
      raw: "v=DMARC1; p=none; p=reject",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Duplicate tag") &&
          v.message.includes("p"),
      ),
    ).toBe(true);
  });

  it("fails on a duplicate rua= tag", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=DMARC1; p=reject; rua=mailto:a@mydomain.com; rua=mailto:b@mydomain.com",
      ],
      raw: "v=DMARC1; p=reject; rua=mailto:a@mydomain.com; rua=mailto:b@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Duplicate tag") &&
          v.message.includes("rua"),
      ),
    ).toBe(true);
  });

  it("does not flag a record with no duplicate tags", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some((v) => v.message.includes("Duplicate tag")),
    ).toBe(false);
  });
});

describe("analyzeDmarc — alignment and failure-reporting tags", () => {
  it("explains strict alignment when adkim=s and aspf=s", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:r@mydomain.com",
      ],
      raw: "v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("DKIM alignment") && v.message.includes("strict"),
      ),
    ).toBe(true);
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("SPF alignment") && v.message.includes("strict"),
      ),
    ).toBe(true);
  });

  it("explains strict DKIM and SPF alignment plus fo=1 when all three are set", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=DMARC1; p=reject; adkim=s; aspf=s; fo=1; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
      ],
      raw: "v=DMARC1; p=reject; adkim=s; aspf=s; fo=1; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("DKIM alignment") && v.message.includes("strict"),
      ),
    ).toBe(true);
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("SPF alignment") && v.message.includes("strict"),
      ),
    ).toBe(true);
    // fo=1 should explain what it means, not just mention the value
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("fo=1") &&
          v.message.includes("any authentication mechanism fails"),
      ),
    ).toBe(true);
  });

  it("explains the relaxed default alignment when adkim/aspf are absent", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("DKIM alignment") &&
          v.message.includes("relaxed") &&
          v.message.includes("default"),
      ),
    ).toBe(true);
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("SPF alignment") &&
          v.message.includes("relaxed") &&
          v.message.includes("default"),
      ),
    ).toBe(true);
  });

  it("warns on an invalid adkim value and still describes relaxed handling", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; adkim=x; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; adkim=x; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("adkim=x") &&
          v.message.includes("only defines r and s"),
      ),
    ).toBe(true);
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("DKIM alignment") &&
          v.message.includes("relaxed") &&
          v.message.includes("default"),
      ),
    ).toBe(true);
  });

  it("warns on an invalid aspf value and still describes relaxed handling", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; aspf=foo; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; aspf=foo; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("aspf=foo") &&
          v.message.includes("only defines r and s"),
      ),
    ).toBe(true);
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("SPF alignment") &&
          v.message.includes("relaxed") &&
          v.message.includes("default"),
      ),
    ).toBe(true);
  });

  it("does not warn on valid adkim=r / aspf=r values", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=DMARC1; p=reject; adkim=r; aspf=r; rua=mailto:r@mydomain.com",
      ],
      raw: "v=DMARC1; p=reject; adkim=r; aspf=r; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some((v) =>
        v.message.includes("only defines r and s"),
      ),
    ).toBe(false);
  });

  it("explains the fo=1 failure-reporting option when present", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=DMARC1; p=reject; fo=1; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
      ],
      raw: "v=DMARC1; p=reject; fo=1; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("fo=1") &&
          v.message.includes("any authentication mechanism fails"),
      ),
    ).toBe(true);
  });

  it("explains the fo=0 default when fo tag is absent", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("fo=0") &&
          v.message.includes("the default") &&
          v.message.includes("all authentication mechanisms fail"),
      ),
    ).toBe(true);
  });

  it("explains the fo=d DKIM-specific failure-reporting option", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=DMARC1; p=reject; fo=d; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
      ],
      raw: "v=DMARC1; p=reject; fo=d; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("fo=d") &&
          v.message.includes("DKIM") &&
          v.message.includes("fails"),
      ),
    ).toBe(true);
  });

  it("explains the fo=s SPF-specific failure-reporting option", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=DMARC1; p=reject; fo=s; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
      ],
      raw: "v=DMARC1; p=reject; fo=s; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("fo=s") &&
          v.message.includes("SPF") &&
          v.message.includes("fails"),
      ),
    ).toBe(true);
  });

  it("notes that fo has no effect without a ruf address", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; fo=1; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; fo=1; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("fo=1") &&
          v.message.includes("no effect without a ruf address"),
      ),
    ).toBe(true);
  });

  it("explains a valid colon-separated fo combination (fo=1:d)", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=DMARC1; p=reject; fo=1:d; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
      ],
      raw: "v=DMARC1; p=reject; fo=1:d; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("fo=1:d") &&
          v.message.includes("any authentication mechanism fails") &&
          v.message.includes("DKIM evaluation fails"),
      ),
    ).toBe(true);
    // Both tokens are valid — no unrecognized-token warning.
    expect(
      result.validations.some((v) => v.message.includes("unrecognized")),
    ).toBe(false);
  });

  it("warns on an unrecognized fo value (fo=bogus)", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=DMARC1; p=reject; fo=bogus; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
      ],
      raw: "v=DMARC1; p=reject; fo=bogus; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("fo=bogus") &&
          v.message.includes("bogus"),
      ),
    ).toBe(true);
  });

  it("warns on a trailing empty fo token (fo=0:)", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=DMARC1; p=reject; fo=0:; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
      ],
      raw: "v=DMARC1; p=reject; fo=0:; ruf=mailto:f@mydomain.com; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    // The valid "0" token still gets its explanation...
    expect(
      result.validations.some(
        (v) =>
          v.message.includes("fo=0:") &&
          v.message.includes("all authentication mechanisms fail"),
      ),
    ).toBe(true);
    // ...and the empty token after the trailing colon is flagged.
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("fo=0:") &&
          v.message.includes("(empty)"),
      ),
    ).toBe(true);
  });
});

describe("analyzeDmarc — unrecognized policy values (#738)", () => {
  // RFC 7489 §6.6.3 step 6: a record without a valid p=, or with an invalid
  // sp=, gets treated as p=none (when rua is present) or skipped entirely —
  // no enforcement either way. p=Quarntine was observed in production on
  // northampton.k12.nc.us and reported as healthy.
  it("fails on an unrecognized p= value naming the typo", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=Quarntine; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=Quarntine; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) => v.status === "fail" && v.message.includes("Quarntine"),
      ),
    ).toBe(true);
  });

  it("fails on an unrecognized sp= value instead of calling it explicitly set", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; sp=Rejectt; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; sp=Rejectt; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) => v.status === "fail" && v.message.includes("Rejectt"),
      ),
    ).toBe(true);
    expect(
      result.validations.some((v) =>
        v.message.includes("Subdomain policy explicitly set"),
      ),
    ).toBe(false);
  });

  it("keeps p=REJECT a pass (p= is case-insensitive per RFC 7489 §6.3)", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=REJECT; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=REJECT; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(result.status).toBe("pass");
    expect(
      result.validations.some(
        (v) =>
          v.status === "pass" && v.message.includes("Policy is set to reject"),
      ),
    ).toBe(true);
    expect(
      result.validations.some((v) => v.message.includes("Unrecognized")),
    ).toBe(false);
  });

  it("leaves p=quarantine and p=none on their existing severities", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=quarantine; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=quarantine; rua=mailto:r@mydomain.com",
    });
    const quarantine = await analyzeDmarc("mydomain.com");
    expect(
      quarantine.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("Policy is set to quarantine"),
      ),
    ).toBe(true);

    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=none; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=none; rua=mailto:r@mydomain.com",
    });
    const none = await analyzeDmarc("mydomain.com");
    expect(
      none.validations.some(
        (v) =>
          v.status === "fail" && v.message.includes("Policy is set to none"),
      ),
    ).toBe(true);
    expect(
      none.validations.some((v) => v.message.includes("Unrecognized")),
    ).toBe(false);
  });

  it("emits no subdomain-policy validation when sp= is absent", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(result.status).toBe("pass");
    expect(
      result.validations.some((v) => v.message.toLowerCase().includes("sp=")),
    ).toBe(false);
    expect(
      result.validations.some((v) =>
        v.message.includes("Subdomain policy explicitly set"),
      ),
    ).toBe(false);
  });

  it("keeps a valid sp= reported as explicitly set", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=DMARC1; p=reject; sp=quarantine; rua=mailto:r@mydomain.com"],
      raw: "v=DMARC1; p=reject; sp=quarantine; rua=mailto:r@mydomain.com",
    });

    const result = await analyzeDmarc("mydomain.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "pass" &&
          v.message.includes("Subdomain policy explicitly set"),
      ),
    ).toBe(true);
  });
});
