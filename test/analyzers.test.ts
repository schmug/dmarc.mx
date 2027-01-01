import { beforeEach, describe, expect, it, vi } from "vitest";

// Mock the DNS client before importing analyzers
vi.mock("../src/dns/client.js", () => ({
  queryTxt: vi.fn(),
  queryMx: vi.fn(),
}));

import { analyzeDmarc } from "../src/analyzers/dmarc.js";
import { analyzeSpf } from "../src/analyzers/spf.js";
import { queryTxt } from "../src/dns/client.js";

const mockQueryTxt = vi.mocked(queryTxt);

beforeEach(() => {
  vi.resetAllMocks();
});

describe("analyzeDmarc", () => {
  it("returns fail when no record found", async () => {
    mockQueryTxt.mockResolvedValue(null);
    const result = await analyzeDmarc("example.com");
    expect(result.status).toBe("fail");
    expect(result.record).toBeNull();
    expect(result.validations[0].message).toContain("No DMARC record");
  });

  it("parses a valid DMARC record with reject policy", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=DMARC1; p=reject; rua=mailto:d@example.com; pct=100"],
      raw: "v=DMARC1; p=reject; rua=mailto:d@example.com; pct=100",
    });

    const result = await analyzeDmarc("example.com");
    expect(result.status).toBe("pass");
    expect(result.tags?.p).toBe("reject");
    expect(result.tags?.rua).toBe("mailto:d@example.com");
    expect(result.validations.some((v) => v.message.includes("reject"))).toBe(
      true,
    );
  });

  it("warns on p=none", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=DMARC1; p=none"],
      raw: "v=DMARC1; p=none",
    });

    const result = await analyzeDmarc("example.com");
    expect(
      result.validations.some(
        (v) => v.status === "fail" && v.message.includes("none"),
      ),
    ).toBe(true);
  });

  it("warns when no rua configured", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=DMARC1; p=reject"],
      raw: "v=DMARC1; p=reject",
    });

    const result = await analyzeDmarc("example.com");
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("rua"),
      ),
    ).toBe(true);
  });

  it("warns on partial pct", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=DMARC1; p=reject; pct=50"],
      raw: "v=DMARC1; p=reject; pct=50",
    });

    const result = await analyzeDmarc("example.com");
    expect(result.validations.some((v) => v.message.includes("50%"))).toBe(
      true,
    );
  });

  it("fails when TXT record exists but is not a valid DMARC record", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["some random text record"],
      raw: "some random text record",
    });

    const result = await analyzeDmarc("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some((v) =>
        v.message.includes("not a valid DMARC record"),
      ),
    ).toBe(true);
  });

  it("fails when policy tag is missing", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=DMARC1; rua=mailto:d@example.com"],
      raw: "v=DMARC1; rua=mailto:d@example.com",
    });

    const result = await analyzeDmarc("example.com");
    expect(
      result.validations.some(
        (v) => v.status === "fail" && v.message.includes("Missing policy tag"),
      ),
    ).toBe(true);
  });

  it("warns on quarantine policy", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=DMARC1; p=quarantine; rua=mailto:d@example.com"],
      raw: "v=DMARC1; p=quarantine; rua=mailto:d@example.com",
    });

    const result = await analyzeDmarc("example.com");
    expect(result.status).toBe("warn");
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("quarantine"),
      ),
    ).toBe(true);
  });

  it("passes when subdomain policy (sp=) is present", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=DMARC1; p=reject; sp=quarantine"],
      raw: "v=DMARC1; p=reject; sp=quarantine",
    });

    const result = await analyzeDmarc("example.com");
    expect(
      result.validations.some(
        (v) => v.status === "pass" && v.message.includes("Subdomain policy"),
      ),
    ).toBe(true);
  });

  it("passes when forensic reporting (ruf=) is configured", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=DMARC1; p=reject; ruf=mailto:forensic@example.com"],
      raw: "v=DMARC1; p=reject; ruf=mailto:forensic@example.com",
    });

    const result = await analyzeDmarc("example.com");
    expect(
      result.validations.some(
        (v) => v.status === "pass" && v.message.includes("Forensic reporting"),
      ),
    ).toBe(true);
  });

  it("returns pass status when all validations pass", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=DMARC1; p=reject; rua=mailto:d@example.com; pct=100"],
      raw: "v=DMARC1; p=reject; rua=mailto:d@example.com; pct=100",
    });

    const result = await analyzeDmarc("example.com");
    expect(result.status).toBe("pass");
  });
});

describe("analyzeSpf", () => {
  it("returns fail when no record found", async () => {
    mockQueryTxt.mockResolvedValue(null);
    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(result.record).toBeNull();
  });

  it("parses a simple SPF record", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ip4:192.0.2.0/24 -all"],
      raw: "v=spf1 ip4:192.0.2.0/24 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("pass");
    expect(result.lookups_used).toBe(0);
    expect(result.validations.some((v) => v.message.includes("hardfail"))).toBe(
      true,
    );
  });

  it("counts DNS lookup mechanisms", async () => {
    // First call: root domain
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=spf1 include:_spf.google.com mx a -all"],
      raw: "v=spf1 include:_spf.google.com mx a -all",
    });
    // Second call: _spf.google.com include
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=spf1 ip4:35.190.247.0/24 -all"],
      raw: "v=spf1 ip4:35.190.247.0/24 -all",
    });

    const result = await analyzeSpf("example.com");
    // include(1) + mx(1) + a(1) = 3
    expect(result.lookups_used).toBe(3);
  });

  it("warns on softfail ~all", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ~all"],
      raw: "v=spf1 ~all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.validations.some((v) => v.message.includes("softfail"))).toBe(
      true,
    );
  });

  it("fails on +all mechanism", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 +all"],
      raw: "v=spf1 +all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some(
        (v) => v.status === "fail" && v.message.includes("Ends in +all"),
      ),
    ).toBe(true);
  });

  it("warns on ?all (neutral) mechanism", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ?all"],
      raw: "v=spf1 ?all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("neutral"),
      ),
    ).toBe(true);
  });

  it("warns on terms following the all mechanism (RFC 7208 §5.1)", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 -all ip4:192.0.2.1"],
      raw: "v=spf1 -all ip4:192.0.2.1",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some(
        (v) =>
          v.status === "warn" &&
          v.message.includes("unreachable") &&
          v.message.includes("ip4:192.0.2.1"),
      ),
    ).toBe(true);
  });

  it("does not warn when all is the last term", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ip4:192.0.2.1 -all"],
      raw: "v=spf1 ip4:192.0.2.1 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some((v) => v.message.includes("unreachable")),
    ).toBe(false);
  });

  it("warns on deprecated ptr mechanism", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ptr -all"],
      raw: "v=spf1 ptr -all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("deprecated ptr"),
      ),
    ).toBe(true);
  });

  it("warns on deprecated ptr mechanism with a + qualifier", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 +ptr -all"],
      raw: "v=spf1 +ptr -all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("deprecated ptr"),
      ),
    ).toBe(true);
  });

  it("warns on deprecated qualified ptr:domain mechanism with a - qualifier", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 -ptr:example.com -all"],
      raw: "v=spf1 -ptr:example.com -all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some(
        (v) => v.status === "warn" && v.message.includes("deprecated ptr"),
      ),
    ).toBe(true);
  });

  it("reports no deprecated ptr when not present", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ip4:192.0.2.0/24 -all"],
      raw: "v=spf1 ip4:192.0.2.0/24 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some(
        (v) => v.status === "pass" && v.message.includes("No deprecated ptr"),
      ),
    ).toBe(true);
  });

  it("fails when exceeding 10-lookup limit", async () => {
    // Create an SPF record with many include mechanisms
    const includes = Array.from(
      { length: 11 },
      (_, i) => `include:spf${i}.example.com`,
    ).join(" ");
    mockQueryTxt.mockResolvedValueOnce({
      entries: [`v=spf1 ${includes} -all`],
      raw: `v=spf1 ${includes} -all`,
    });
    // Each include lookup returns a simple record
    for (let i = 0; i < 11; i++) {
      mockQueryTxt.mockResolvedValueOnce({
        entries: ["v=spf1 ip4:10.0.0.1 -all"],
        raw: "v=spf1 ip4:10.0.0.1 -all",
      });
    }

    const result = await analyzeSpf("example.com");
    expect(result.lookups_used).toBeGreaterThan(10);
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" && v.message.includes("Exceeds 10-lookup limit"),
      ),
    ).toBe(true);
    const overLimit = result.validations.find((v) =>
      v.message.includes("Exceeds 10-lookup limit"),
    );
    expect(overLimit?.learnAnchor).toBe("/learn/spf#lookup-limit");
  });

  it("handles redirect modifier", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=spf1 redirect=_spf.example.com"],
      raw: "v=spf1 redirect=_spf.example.com",
    });
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=spf1 ip4:192.0.2.0/24 -all"],
      raw: "v=spf1 ip4:192.0.2.0/24 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).not.toBe("fail");
    expect(result.include_tree?.includes.length).toBeGreaterThan(0);
  });

  it("flags empty redirect= target as permerror (RFC 7208 §6.1)", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 redirect= -all"],
      raw: "v=spf1 redirect= -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Empty redirect=") &&
          v.message.includes("permerror"),
      ),
    ).toBe(true);
  });

  it("flags empty exp= target as permerror (RFC 7208 §6.2)", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 exp= -all"],
      raw: "v=spf1 exp= -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Empty exp=") &&
          v.message.includes("permerror"),
      ),
    ).toBe(true);
  });

  it("flags duplicate redirect= modifier as permerror (RFC 7208 §6)", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=spf1 redirect=_spf1.example.com redirect=_spf2.example.com -all",
      ],
      raw: "v=spf1 redirect=_spf1.example.com redirect=_spf2.example.com -all",
    });
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=spf1 ip4:10.0.0.1 -all"],
      raw: "v=spf1 ip4:10.0.0.1 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Duplicate redirect=") &&
          v.message.includes("permerror"),
      ),
    ).toBe(true);
  });

  it("flags duplicate exp= modifier as permerror (RFC 7208 §6)", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: [
        "v=spf1 exp=explain1.example.com exp=explain2.example.com -all",
      ],
      raw: "v=spf1 exp=explain1.example.com exp=explain2.example.com -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Duplicate exp=") &&
          v.message.includes("permerror"),
      ),
    ).toBe(true);
  });

  it("does not flag a single redirect= modifier as a duplicate", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=spf1 redirect=_spf.example.com"],
      raw: "v=spf1 redirect=_spf.example.com",
    });
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=spf1 ip4:192.0.2.0/24 -all"],
      raw: "v=spf1 ip4:192.0.2.0/24 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some((v) => v.message.includes("Duplicate redirect=")),
    ).toBe(false);
  });

  it("handles bare v=spf1 record", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1"],
      raw: "v=spf1",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).not.toBe("fail");
    expect(result.record).toBe("v=spf1");
  });

  it("detects circular self-include and reports permerror", async () => {
    mockQueryTxt.mockImplementation(async (name: string) => {
      if (name === "pcsnc.us") {
        return {
          entries: ["v=spf1 include:pcsnc.us include:_spf.google.com ~all"],
          raw: "v=spf1 include:pcsnc.us include:_spf.google.com ~all",
        };
      }
      if (name === "_spf.google.com") {
        return {
          entries: ["v=spf1 ip4:35.190.247.0/24 -all"],
          raw: "v=spf1 ip4:35.190.247.0/24 -all",
        };
      }
      return null;
    });

    const result = await analyzeSpf("pcsnc.us");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) => v.status === "fail" && v.message.includes("Circular include"),
      ),
    ).toBe(true);
    // include:pcsnc.us(1) + include:_spf.google.com(1) = 2
    expect(result.lookups_used).toBe(2);
  });

  it("detects indirect circular include (A -> B -> A)", async () => {
    mockQueryTxt.mockImplementation(async (name: string) => {
      if (name === "a.example.com") {
        return {
          entries: ["v=spf1 include:b.example.com -all"],
          raw: "v=spf1 include:b.example.com -all",
        };
      }
      if (name === "b.example.com") {
        return {
          entries: ["v=spf1 include:a.example.com -all"],
          raw: "v=spf1 include:a.example.com -all",
        };
      }
      return null;
    });

    const result = await analyzeSpf("a.example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) => v.status === "fail" && v.message.includes("Circular include"),
      ),
    ).toBe(true);
    // a includes b(1), b includes a(1) but cycle stops = 2
    expect(result.lookups_used).toBe(2);
  });

  it("accepts the same include reached through two branches", async () => {
    const records: Record<string, string> = {
      "example.com":
        "v=spf1 include:shared.example include:vendor.example -all",
      "vendor.example": "v=spf1 include:shared.example -all",
      "shared.example": "v=spf1 ip4:192.0.2.0/24 -all",
    };
    mockQueryTxt.mockImplementation(async (name: string) =>
      records[name] ? { entries: [records[name]], raw: records[name] } : null,
    );

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("pass");
    // Receivers evaluate the shared record twice, so it counts twice.
    expect(result.lookups_used).toBe(3);
  });

  it("fails with permerror when multiple SPF records are published (RFC 7208 §4.5)", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: [
        "v=spf1 ip4:192.0.2.0/24 -all",
        "v=spf1 ip4:198.51.100.0/24 ~all",
      ],
      raw: "v=spf1 ip4:192.0.2.0/24 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" && v.message.includes("Multiple SPF records"),
      ),
    ).toBe(true);
  });

  it("does not flag multiple-record permerror for a single record", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ip4:192.0.2.0/24 -all"],
      raw: "v=spf1 ip4:192.0.2.0/24 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some((v) =>
        v.message.includes("Multiple SPF records"),
      ),
    ).toBe(false);
  });

  it("fails with permerror when more than 2 void lookups occur (RFC 7208 §4.6.4)", async () => {
    mockQueryTxt.mockImplementation(async (name: string) => {
      if (name === "example.com") {
        return {
          entries: [
            "v=spf1 include:a.void.test include:b.void.test include:c.void.test -all",
          ],
          raw: "v=spf1 include:a.void.test include:b.void.test include:c.void.test -all",
        };
      }
      // Every include target resolves to NXDOMAIN/NODATA → void lookup.
      return null;
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) => v.status === "fail" && v.message.includes("void"),
      ),
    ).toBe(true);
  });

  it("does not flag a void-lookup permerror at or below 2 void lookups", async () => {
    mockQueryTxt.mockImplementation(async (name: string) => {
      if (name === "example.com") {
        return {
          entries: ["v=spf1 include:a.void.test include:b.void.test -all"],
          raw: "v=spf1 include:a.void.test include:b.void.test -all",
        };
      }
      return null;
    });

    const result = await analyzeSpf("example.com");
    expect(result.validations.some((v) => v.message.includes("void"))).toBe(
      false,
    );
  });

  it("fails when a typo'd mechanism is present (RFC 7208 §4.6.1 unknown term)", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 inculde:spf.google.com -all"],
      raw: "v=spf1 inculde:spf.google.com -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Unknown") &&
          v.message.includes("inculde:spf.google.com"),
      ),
    ).toBe(true);
  });

  it("flags multiple unknown terms in a single validation (RFC 7208 §4.6.1)", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 inculde:a.example.com somejunk -all"],
      raw: "v=spf1 inculde:a.example.com somejunk -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    const unknownValidation = result.validations.find(
      (v) => v.status === "fail" && v.message.includes("Unknown"),
    );
    expect(unknownValidation?.message).toContain("inculde:a.example.com");
    expect(unknownValidation?.message).toContain("somejunk");
  });

  it("does not flag unknown terms for a clean record with all known mechanisms", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx include:_spf.example.com ~all",
      ],
      raw: "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx include:_spf.example.com ~all",
    });
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=spf1 ip4:203.0.113.0/24 -all"],
      raw: "v=spf1 ip4:203.0.113.0/24 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.validations.some((v) => v.message.includes("Unknown"))).toBe(
      false,
    );
  });

  it("flags an ip4 prefix length over 32 (RFC 7208 §5.6)", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ip4:192.0.2.1/33 -all"],
      raw: "v=spf1 ip4:192.0.2.1/33 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Invalid ip4/ip6") &&
          v.message.includes("ip4:192.0.2.1/33"),
      ),
    ).toBe(true);
  });

  it("flags an invalid ip4 address with an out-of-range octet", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ip4:999.1.1.1 -all"],
      raw: "v=spf1 ip4:999.1.1.1 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Invalid ip4/ip6") &&
          v.message.includes("ip4:999.1.1.1"),
      ),
    ).toBe(true);
  });

  it("flags an ip6 prefix length over 128 (RFC 7208 §5.6)", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ip6:2001:db8::/129 -all"],
      raw: "v=spf1 ip6:2001:db8::/129 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Invalid ip4/ip6") &&
          v.message.includes("ip6:2001:db8::/129"),
      ),
    ).toBe(true);
  });

  it("flags an invalid ip6 address", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ip6:gggg::1 -all"],
      raw: "v=spf1 ip6:gggg::1 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Invalid ip4/ip6") &&
          v.message.includes("ip6:gggg::1"),
      ),
    ).toBe(true);
  });

  it("accepts valid ip4 boundary prefixes /0 and /32", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ip4:0.0.0.0/0 ip4:192.0.2.1/32 -all"],
      raw: "v=spf1 ip4:0.0.0.0/0 ip4:192.0.2.1/32 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some((v) => v.message.includes("Invalid ip4/ip6")),
    ).toBe(false);
  });

  it("accepts valid ip6 boundary prefixes /0 and /128", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 ip6:::/0 ip6:2001:db8::1/128 -all"],
      raw: "v=spf1 ip6:::/0 ip6:2001:db8::1/128 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some((v) => v.message.includes("Invalid ip4/ip6")),
    ).toBe(false);
  });

  it("flags an invalid macro-letter in an include: target (RFC 7208 §7.1)", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 include:%{z}._spf.example.com -all"],
      raw: "v=spf1 include:%{z}._spf.example.com -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Malformed macro syntax") &&
          v.message.includes("include:%{z}._spf.example.com"),
      ),
    ).toBe(true);
    // Malformed macro target is not resolved — only the root record's own lookup counts.
    expect(mockQueryTxt).toHaveBeenCalledTimes(1);
  });

  it("flags an unterminated macro in an include: target", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 include:%{d._spf.example.com -all"],
      raw: "v=spf1 include:%{d._spf.example.com -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" && v.message.includes("Malformed macro syntax"),
      ),
    ).toBe(true);
  });

  it("flags a stray percent sign in a redirect= target", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 redirect=%foo.example.com"],
      raw: "v=spf1 redirect=%foo.example.com",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Malformed macro syntax") &&
          v.message.includes("redirect=%foo.example.com"),
      ),
    ).toBe(true);
    // The malformed redirect target is never resolved.
    expect(mockQueryTxt).toHaveBeenCalledTimes(1);
  });

  it("flags a malformed macro in an exists: target", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 exists:%{x}.example.com -all"],
      raw: "v=spf1 exists:%{x}.example.com -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Malformed macro syntax") &&
          v.message.includes("exists:%{x}.example.com"),
      ),
    ).toBe(true);
  });

  it("does not flag valid macros in include:/exists:/redirect= targets", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: [
        "v=spf1 include:%{ir}.%{d}._spf.example.com exists:%{s}.example.com redirect=%%._spf2.example.com",
      ],
      raw: "v=spf1 include:%{ir}.%{d}._spf.example.com exists:%{s}.example.com redirect=%%._spf2.example.com",
    });
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=spf1 ip4:192.0.2.0/24 -all"],
      raw: "v=spf1 ip4:192.0.2.0/24 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some((v) => v.message.includes("Malformed macro")),
    ).toBe(false);
  });

  it("does not flag the %%, %_, and %- literal escapes", async () => {
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=spf1 include:%%.%_.%-._spf.example.com -all"],
      raw: "v=spf1 include:%%.%_.%-._spf.example.com -all",
    });
    mockQueryTxt.mockResolvedValueOnce({
      entries: ["v=spf1 ip4:192.0.2.0/24 -all"],
      raw: "v=spf1 ip4:192.0.2.0/24 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some((v) => v.message.includes("Malformed macro")),
    ).toBe(false);
  });

  it("flags a malformed macro nested inside an included record", async () => {
    mockQueryTxt.mockImplementation(async (name: string) => {
      if (name === "example.com") {
        return {
          entries: ["v=spf1 include:_spf.example.com -all"],
          raw: "v=spf1 include:_spf.example.com -all",
        };
      }
      if (name === "_spf.example.com") {
        return {
          entries: ["v=spf1 include:%{q}.example.net -all"],
          raw: "v=spf1 include:%{q}.example.net -all",
        };
      }
      return null;
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Malformed macro syntax") &&
          v.message.includes("include:%{q}.example.net"),
      ),
    ).toBe(true);
  });

  it("accepts valid a/mx dual-cidr-length suffixes", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 a/24 mx//64 a:host.example.com/24//64 -all"],
      raw: "v=spf1 a/24 mx//64 a:host.example.com/24//64 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(
      result.validations.some((v) =>
        v.message.includes("Invalid a/mx dual-cidr-length"),
      ),
    ).toBe(false);
  });

  it("flags an a mechanism with an ip4-cidr-length over 32 (RFC 7208 §5.3)", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 a/33 -all"],
      raw: "v=spf1 a/33 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Invalid a/mx dual-cidr-length") &&
          v.message.includes("a/33"),
      ),
    ).toBe(true);
  });

  it("flags an mx mechanism with an ip6-cidr-length over 128 (RFC 7208 §5.4)", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 mx//129 -all"],
      raw: "v=spf1 mx//129 -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Invalid a/mx dual-cidr-length") &&
          v.message.includes("mx//129"),
      ),
    ).toBe(true);
  });

  it("flags an a mechanism with a malformed trailing-slash cidr suffix", async () => {
    mockQueryTxt.mockResolvedValue({
      entries: ["v=spf1 a/24/ -all"],
      raw: "v=spf1 a/24/ -all",
    });

    const result = await analyzeSpf("example.com");
    expect(result.status).toBe("fail");
    expect(
      result.validations.some(
        (v) =>
          v.status === "fail" &&
          v.message.includes("Invalid a/mx dual-cidr-length") &&
          v.message.includes("a/24/"),
      ),
    ).toBe(true);
  });
});
