import { queryNameStatus, queryTxt } from "../dns/client.js";
import { DnsLookupError } from "../dns/errors.js";
import type { ScanBudget } from "../dns/scan-budget.js";
import { LEARN_ANCHORS, learnAnchorHref } from "../shared/learn-anchors.js";
import { parseTags } from "../shared/parse-tags.js";
import type { DkimResult, DkimSelectorResult, Validation } from "./types.js";

export const COMMON_SELECTORS = [
  "google",
  "selector1",
  "selector2",
  "default",
  "dkim",
  "s1",
  "s2",
  "k1",
  "k2",
  "k3",
  "mail",
  "email",
  "pm",
  "protonmail",
  "protonmail2",
  "protonmail3",
  "fm1",
  "fm2",
  "fm3",
  "mandrill",
  "mxvault",
  "smtp",
  "cm",
  "amazonses",
  "ses",
  "everlytickey1",
  "everlytickey2",
  "dkim1",
  "dkim2",
  "mailo",
  "postmark",
  "turbo-smtp",
  "cf2024-1",
  "cf2024-2",
  "cf2025-1",
  "cf2025-2",
  "agentmail",
];

const PROVIDER_SELECTORS: Record<string, string[]> = {
  "Google Workspace": ["google"],
  "Microsoft 365": ["selector1", "selector2"],
  "Proton Mail": ["protonmail", "protonmail2", "protonmail3"],
  "Zoho Mail": ["default"],
  Fastmail: ["fm1", "fm2", "fm3"],
  "Rackspace Email": ["mail"],
};

export async function analyzeDkim(
  domain: string,
  customSelectors: string[] = [],
  providerNames: string[] = [],
  budget?: ScanBudget,
): Promise<DkimResult> {
  const unique = [...new Set([...COMMON_SELECTORS, ...customSelectors])];
  const prioritized = providerNames.flatMap(
    (name) => PROVIDER_SELECTORS[name] ?? [],
  );
  const prioritySet = new Set(prioritized);
  const allSelectors = [
    ...prioritized.filter((s) => unique.includes(s)),
    ...unique.filter((s) => !prioritySet.has(s)),
  ];

  const results = await Promise.allSettled(
    allSelectors.map((sel) => probeSelector(domain, sel, budget)),
  );

  const selectors: Record<string, DkimSelectorResult> = {};
  for (let i = 0; i < allSelectors.length; i++) {
    const result = results[i];
    if (result.status === "fulfilled") {
      selectors[allSelectors[i]] = result.value;
    } else {
      selectors[allSelectors[i]] = { found: false };
    }
  }

  // ⚡ Bolt Optimization: Use for...in instead of Object.entries().filter().map()
  // Avoids allocating multiple intermediate arrays (found, weakKeys, revoked, testing)
  // which reduces GC pressure on this hot path.
  let foundCount = 0;
  const weakKeyNames: string[] = [];
  const ed25519Names: string[] = [];
  const revokedNames: string[] = [];
  const testingNames: string[] = [];
  const invalidBase64Names: string[] = [];

  for (const name in selectors) {
    const v = selectors[name];
    if (v.found) {
      foundCount++;
      if (v.key_type === "ed25519") {
        ed25519Names.push(name);
      } else if (v.key_bits && v.key_bits < 2048) {
        weakKeyNames.push(name);
      }
      if (v.revoked) revokedNames.push(name);
      if (v.testing) testingNames.push(name);
      if (v.invalid_base64) invalidBase64Names.push(name);
    }
  }

  const validations: Validation[] = [];
  let unlistedKeys = false;
  let lookupError: DkimResult["lookup_error"];

  if (foundCount === 0) {
    try {
      unlistedKeys = await hasUnlistedKeys(domain, budget);
    } catch (err) {
      if (!(err instanceof DnsLookupError)) throw err;
      lookupError = { code: err.code, message: err.message };
    }
  }

  if (unlistedKeys) {
    validations.push({
      status: "warn",
      message:
        "DKIM keys are published for this domain, but not at any common selector. Scan again with your selector to check the key itself",
      learnAnchor: learnAnchorHref(LEARN_ANCHORS.dkimFindSelector),
    });
  } else if (foundCount > 0) {
    validations.push({
      status: "pass",
      message: `${foundCount} DKIM selector${foundCount > 1 ? "s" : ""} found`,
    });
  } else {
    validations.push({
      status: "fail",
      message:
        "No DKIM selectors found among common selectors — try specifying a custom selector",
      learnAnchor: learnAnchorHref(LEARN_ANCHORS.dkimFindSelector),
    });
  }

  // Explicitly acknowledge Ed25519 keys as modern and strong
  if (ed25519Names.length > 0) {
    validations.push({
      status: "pass",
      message: `${ed25519Names.join(", ")} — Ed25519 key — modern curve, strong by construction`,
    });
  }

  // Check for weak keys
  if (weakKeyNames.length > 0) {
    validations.push({
      status: "warn",
      message: `${weakKeyNames.join(", ")} — RSA key under 2048 bits (weak)`,
      learnAnchor: learnAnchorHref(LEARN_ANCHORS.dkimKeyRotation),
    });
  }

  // Check for revoked keys
  if (revokedNames.length > 0) {
    validations.push({
      status: "warn",
      message: `${revokedNames.join(", ")} — key revoked (empty p= tag)`,
    });
  }

  // Check for testing mode
  if (testingNames.length > 0) {
    validations.push({
      status: "warn",
      message: `${testingNames.join(", ")} — in testing mode (t=y)`,
    });
  }

  // Check for malformed base64 in p= (RFC 6376 3.6.1)
  if (invalidBase64Names.length > 0) {
    validations.push({
      status: "fail",
      message: `${invalidBase64Names.join(", ")} — DKIM key p= is not valid base64`,
    });
  }

  const hasFailure = validations.some((v) => v.status === "fail");
  const hasWarn = validations.some((v) => v.status === "warn");
  const status = hasFailure ? "fail" : hasWarn ? "warn" : "pass";

  return {
    status,
    selectors,
    ...(unlistedKeys && { unlisted_keys: true }),
    ...(lookupError && { lookup_error: lookupError }),
    validations,
  };
}

// Selectors cannot be listed from DNS, but DNS does reveal whether any exist.
// If _domainkey.<domain> exists without a record of its own, something is
// published beneath it. Two cases stay unproven and return false: a legacy
// DomainKeys policy record sitting on _domainkey itself, and nameservers that
// say every name exists (Cloudflare with DNSSEC, among others). Made-up control
// selectors catch the second. There are three because a domain split across two
// DNS providers can give a different answer each time.
const CONTROL_SELECTORS = [
  "dmarcheck-control-1",
  "dmarcheck-control-2",
  "dmarcheck-control-3",
];

async function hasUnlistedKeys(
  domain: string,
  budget?: ScanBudget,
): Promise<boolean> {
  const [parent, ...controls] = await Promise.all(
    ["", ...CONTROL_SELECTORS.map((selector) => `${selector}.`)].map((prefix) =>
      queryNameStatus(`${prefix}_domainkey.${domain}`, budget),
    ),
  );
  return parent.exists && !parent.hasAnswer && controls.every((c) => !c.exists);
}

async function probeSelector(
  domain: string,
  selector: string,
  budget?: ScanBudget,
): Promise<DkimSelectorResult> {
  const txt = await queryTxt(`${selector}._domainkey.${domain}`, budget);
  if (!txt) return { found: false };

  const dkimRecord = txt.entries.find(
    (e) => e.includes("v=DKIM1") || e.includes("p="),
  );
  if (!dkimRecord) return { found: false };

  const tags = parseTags(dkimRecord, { lowercaseKeys: false });

  const keyType = tags.k || "rsa";
  const publicKey = tags.p || "";
  const revoked = publicKey === "";
  const testing = tags.t === "y";

  // Estimate key bits from DER-encoded public key byte length
  let keyBits: number | undefined;
  let invalidBase64 = false;
  if (publicKey && keyType === "rsa") {
    try {
      const decoded = atob(publicKey.replace(/\s/g, ""));
      keyBits = estimateRsaKeyBits(decoded.length);
    } catch {
      invalidBase64 = true;
    }
  }

  return {
    found: true,
    key_type: keyType,
    key_bits: keyBits,
    testing,
    revoked,
    invalid_base64: invalidBase64,
  };
}

/**
 * Map DER-encoded SubjectPublicKeyInfo byte length to standard RSA key size.
 * Known DER sizes: 1024-bit ≈ 162 bytes, 2048-bit ≈ 294 bytes, 4096-bit ≈ 550 bytes.
 * Uses ranges to account for slight variations in key parameters.
 */
function estimateRsaKeyBits(derLength: number): number {
  if (derLength <= 200) return 1024;
  if (derLength <= 400) return 2048;
  return 4096;
}
