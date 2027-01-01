import * as Sentry from "@sentry/cloudflare";
import {
  type AlertPayload,
  detectGradeDrop,
  detectProtocolRegressions,
} from "../alerts/detector.js";
import type { ScanResult } from "../analyzers/types.js";
import { recordAlerts } from "../db/alerts.js";
import { type Domain, getDueDomains } from "../db/domains.js";
import { recordScan } from "../db/scans.js";
import { getUserById } from "../db/users.js";
import { scan } from "../orchestrator.js";
import type { ScoringConfig } from "../shared/scoring.js";
import { parseSelectors } from "../shared/selectors.js";
import { fireScanCompletedWebhook } from "../webhooks/triggers.js";

export interface RescanResult {
  scanned: number;
  alerts: number;
  errors: number;
  /** Due domains deliberately not attempted this run — deferred to the next. */
  skipped: number;
  /** Held scans that verified on the sequential retry before adjudication. */
  recovered: number;
}

type WebhookFireFn = (
  db: D1Database,
  userId: string,
  input: {
    domain: string;
    grade: string;
    scanId: string | number;
    trigger: "cron";
  },
) => Promise<void>;

interface RescanDeps {
  db: D1Database;
  now: number;
  batchSize?: number;
  scanFn?: (domain: string) => Promise<ScanResult>;
  // Self-host scoring rubric override, forwarded to scan() (issue #25).
  scoringConfig?: Partial<ScoringConfig>;
  // Optional Spamhaus DQS key, forwarded to scan() (issue #587); absent → no-op.
  dnsblKey?: string;
  fireWebhookFn?: WebhookFireFn;
  // #700 knobs; see MAX_DOMAINS_PER_RUN / DEGRADED_STREAK_LIMIT.
  maxDomainsPerRun?: number;
  degradedStreakLimit?: number;
}

interface PreviousProtocolStatuses {
  dmarc?: string;
  spf?: string;
  dkim?: string;
  bimi?: string;
  mta_sts?: string;
}

// Reads the most recent scan_history row's protocol_results (parsed JSON) so
// we can diff protocol statuses. Returns null on first-ever scan or when the
// row is missing / unparseable — detectProtocolRegressions handles null.
async function getPreviousProtocolStatuses(
  db: D1Database,
  domainId: number,
): Promise<PreviousProtocolStatuses | null> {
  const row = await db
    .prepare(
      "SELECT protocol_results FROM scan_history WHERE domain_id = ? ORDER BY scanned_at DESC LIMIT 1",
    )
    .bind(domainId)
    .first<{ protocol_results: string | null }>();
  if (!row?.protocol_results) return null;
  try {
    const parsed = JSON.parse(row.protocol_results) as Record<
      string,
      { status?: string }
    >;
    return {
      dmarc: parsed.dmarc?.status,
      spf: parsed.spf?.status,
      dkim: parsed.dkim?.status,
      bimi: parsed.bimi?.status,
      mta_sts: parsed.mta_sts?.status,
    };
  } catch {
    return null;
  }
}

function extractStatuses(result: ScanResult): PreviousProtocolStatuses {
  return {
    dmarc: result.protocols.dmarc.status,
    spf: result.protocols.spf.status,
    dkim: result.protocols.dkim.status,
    bimi: result.protocols.bimi.status,
    mta_sts: result.protocols.mta_sts.status,
  };
}

function resultChanged(
  domain: Domain,
  prevStatuses: PreviousProtocolStatuses | null,
  result: ScanResult,
): boolean {
  if (result.grade !== domain.last_grade) return true;
  if (!prevStatuses) return true;
  const next = extractStatuses(result);
  return (
    prevStatuses.dmarc !== next.dmarc ||
    prevStatuses.spf !== next.spf ||
    prevStatuses.dkim !== next.dkim ||
    prevStatuses.bimi !== next.bimi ||
    prevStatuses.mta_sts !== next.mta_sts
  );
}

// #700 — a scan whose DNS lookups failed is not a verdict about the domain.
// These three protocols determine the grade: scoring.ts returns a flat D on a
// DMARC lookup_error, and MX/SPF drive the modifiers. If any of them could not
// be read, the computed grade describes the lookup, not the domain, so it is
// never alerted on. Alerting on it is what fired 137 alerts in one run.
const GRADE_CRITICAL_PROTOCOLS = ["dmarc", "spf", "mx"] as const;

function lookupErrorCode(result: ScanResult): string | null {
  for (const id of GRADE_CRITICAL_PROTOCOLS) {
    const code = result.protocols[id].lookup_error?.code;
    if (code) return code;
  }
  // DKIM caps the grade at D too, but stays out of the list above: that list
  // also decides when a whole run looks like a resolver outage (#752).
  return result.protocols.dkim.lookup_error?.code ?? null;
}

// Whose fault the lookup failure is decides whether we defer the domain or
// record it. This distinction is load-bearing, not cosmetic:
//
//   OUR fault — the invocation could not issue the query at all. EBADQUERY is
//   raised only when workerd's DoH fetch() itself throws, i.e. the
//   per-invocation subrequest allowance is spent; BUDGET_EXCEEDED /
//   SCAN_DEADLINE are our own guards; analyzer_error is an internal blow-up.
//   These say nothing about the domain, so the result is discarded and the
//   domain left due.
//
//   THE DOMAIN'S (or the network's) — DNS_TIMEOUT, ESERVFAIL, EBADRESP,
//   EREFUSED: the query went out and came back bad. That IS a finding about
//   the domain (real senders see it too), so it is recorded like any other
//   result — just never alerted on.
//
// Deferring domain-side faults instead would starve the queue: `getDueDomains`
// orders by `last_scanned_at ASC`, so a domain with dead nameservers would sort
// FIRST on every subsequent run, hold a MAX_DOMAINS_PER_RUN slot forever, and —
// once enough clustered at the head — trip DEGRADED_STREAK_LIMIT before a
// single healthy domain was scanned. This portfolio already carries ~10 such
// domains (the DNS_TIMEOUT set).
const OUR_FAULT_CODES = new Set([
  "EBADQUERY",
  "BUDGET_EXCEEDED",
  "SCAN_DEADLINE",
  "analyzer_error",
]);

// Backstop for a fault we blame on ourselves that nevertheless never clears
// (say an analyzer that reliably throws on one domain's records). Past this
// much staleness the domain is recorded with its lookup_error anyway, so
// `last_scanned_at` advances and it can never hold a slot indefinitely. The
// invariant is unconditional: no domain can be deferred forever.
const MAX_DEFERRAL_SECONDS = 3 * 24 * 60 * 60;

function deferralExhausted(domain: Domain, now: number): boolean {
  const cadence =
    domain.scan_frequency === "monthly" ? 30 * 24 * 60 * 60 : 7 * 24 * 60 * 60;
  // last_scanned_at null = never successfully scanned; measure from creation
  // so a never-scannable domain can't sit at the head of NULLS FIRST forever.
  const since = domain.last_scanned_at ?? domain.created_at;
  return now - since > cadence + MAX_DEFERRAL_SECONDS;
}

// #752 — a run-level resolver failure looks exactly like a domain-side one at
// the single-domain level: every grade-critical protocol comes back
// DNS_TIMEOUT, whether that domain's nameservers are dead or our own resolver
// path is. The two are only distinguishable by how much of the RUN looks that
// way, which is not known until the run ends. So such a scan is held back
// rather than written immediately, and the run adjudicates it at the end.
// `forced` marks a domain past the MAX_DEFERRAL_SECONDS backstop: it is written
// whatever the verdict, but still counts toward it — dropping it from the tally
// would let a long outage dilute the fraction and flip the whole run to
// "record everything".
type HeldScan = { domain: Domain; result: ScanResult; forced: boolean };

function allCriticalLookupsFailed(result: ScanResult): boolean {
  return GRADE_CRITICAL_PROTOCOLS.every(
    (id) => result.protocols[id].lookup_error !== undefined,
  );
}

async function rescanOne(
  deps: RescanDeps,
  domain: Domain,
): Promise<{
  alerts: number;
  error?: unknown;
  degraded?: boolean;
  held?: HeldScan;
}> {
  const scanFn =
    deps.scanFn ??
    ((domainName: string) =>
      scan(
        domainName,
        parseSelectors(domain.dkim_selectors ?? undefined),
        deps.scoringConfig ?? {},
        undefined,
        deps.dnsblKey,
      ));
  const prevStatuses = await getPreviousProtocolStatuses(deps.db, domain.id);

  let result: ScanResult;
  try {
    result = await scanFn(domain.domain);
  } catch (err) {
    return { alerts: 0, error: err };
  }

  // Our own fault and not yet stale enough to force through: discard the
  // result and leave last_scanned_at untouched, so the domain stays due and is
  // retried at the front of the next run's `ORDER BY last_scanned_at ASC`.
  const errorCode = lookupErrorCode(result);
  if (
    errorCode &&
    OUR_FAULT_CODES.has(errorCode) &&
    !deferralExhausted(domain, deps.now)
  ) {
    Sentry.addBreadcrumb({
      category: "cron.rescan",
      message: `Deferring ${domain.domain}: could not issue DNS lookups (${errorCode})`,
      data: { domain: domain.domain, code: errorCode },
      level: "warning",
    });
    return { alerts: 0, degraded: true };
  }

  // Domain-side fault on every grade-critical protocol: plausible for one
  // domain, and exactly what a dead resolver looks like for all of them. Hand it
  // to the run to adjudicate (#752). A domain past the staleness backstop is
  // held too, but marked forced so a run-level discard still writes it — no
  // domain can be held back forever.
  if (errorCode && allCriticalLookupsFailed(result)) {
    return {
      alerts: 0,
      held: { domain, result, forced: deferralExhausted(domain, deps.now) },
    };
  }

  await recordScan(deps.db, {
    domainId: domain.id,
    grade: result.grade,
    scoreFactors: result.breakdown.factors,
    protocolResults: result.protocols,
    scannedAt: deps.now,
  });

  // An unverifiable scan is recorded (so the domain advances) but never
  // asserts its grade to an outbound channel: the same false-claim reasoning
  // as the alert gate below applies to a webhook carrying `grade: "D"` for a
  // scan we could not complete (#703).
  const user = await getUserById(deps.db, domain.user_id);
  const shouldFireWebhook =
    !errorCode &&
    (!user?.notify_on_change_only ||
      resultChanged(domain, prevStatuses, result));
  if (shouldFireWebhook) {
    const fireWebhook = deps.fireWebhookFn ?? fireScanCompletedWebhook;
    await fireWebhook(deps.db, domain.user_id, {
      domain: domain.domain,
      grade: result.grade,
      scanId: domain.id,
      trigger: "cron",
    });
  }

  // An unverifiable scan is recorded (so the domain advances) but never
  // alerted on: "your grade dropped to D" off a lookup we could not complete
  // is the false-alarm this issue is about, whoever's fault the lookup was.
  const alerts: AlertPayload[] = [];
  if (!errorCode) {
    const gradeAlert = detectGradeDrop(domain.last_grade, result.grade);
    if (gradeAlert) alerts.push(gradeAlert);
    alerts.push(
      ...detectProtocolRegressions(prevStatuses, extractStatuses(result)),
    );
  }

  if (alerts.length > 0) {
    await recordAlerts(
      deps.db,
      alerts.map((alert) => ({
        domainId: domain.id,
        type: alert.type,
        previousValue: alert.previousValue,
        newValue: alert.newValue,
        createdAt: deps.now,
      })),
    );
  }

  return { alerts: alerts.length };
}

// #700 — per-invocation domain ceiling.
//
// In workerd, `node:dns` is not c-ares: it is a DoH client that fetch()es
// https://cloudflare-dns.com/dns-query for every lookup (see the polyfill's
// sendDnsRequest). Every DNS query a scan makes is therefore a Workers
// SUBREQUEST, and subrequests are capped per invocation, not per second. A
// full-portfolio run exhausts that allowance partway through; from then on
// every fetch() throws, the polyfill reports EBADQUERY, and it never recovers
// for the rest of the invocation — which is exactly the observed hard cliff at
// a fixed position with 100% failure after it and 0% correlation with batching.
//
// Note this is NOT the module-level `new dns.promises.Resolver()` handle in
// src/dns/client.ts: workerd's Resolver is a stateless pass-through to the
// same module functions and holds no socket, so recycling it changes nothing.
//
// 400 is derived from the subrequest ceiling, not wall time. #723 step 1
// (PR #722) added a top-level `[limits] subrequests = 100000` block to
// wrangler.toml; a 2026-09-26 check of the deployed `dmarcheck` script
// settings confirmed both that the raised limit is live and that the
// account's usage_model is `standard` (the model the `limits` key requires
// to take effect at all — see #723). At ~52 subrequests per domain scanned,
// 400 domains costs ~20,800 subrequests — comfortably under the 100,000
// ceiling, not anywhere near the ~1,900-domain theoretical max. Production
// monitors ~362 domains, so 400 covers the full portfolio in one nightly
// invocation instead of rotating across ~3. Deferred domains still keep
// their old last_scanned_at and sort FIRST in the next run's
// `ORDER BY last_scanned_at ASC` — the rotation mechanism that made the old
// 150 cap tolerable stays in place as a backstop if the portfolio outgrows
// this cap again. DEGRADED_STREAK_LIMIT below is unchanged and remains the
// circuit breaker if the allowance is ever spent anyway.
//
// Pro domains are due daily (getDueDomains, #909), so the steady-state load is
// no longer "whatever came due this week": ~338 Pro-user domains plus a few
// free ones are due every night, roughly 18-20k of the 100k subrequest limit
// (~52 per domain). Pro sorts first, so the cap never starves it. When due
// domains exceed this cap runDueRescans logs a Sentry warning with the count —
// raise the cap (subrequest-safe up to ~1,900) before Pro users miss a night.
const MAX_DOMAINS_PER_RUN = 400;

// Backstop for when the ceiling above is still too high (a heavier-than-usual
// portfolio, or a platform limit lower than the measured one). Once this many
// domains in a row are DEFERRED — meaning we could not issue their lookups at
// all — the invocation's outbound allowance is spent: continuing cannot produce
// a usable scan and only burns wall-clock, so stop and let the next run pick up
// the remainder. 10 = two default batches. Only deferrals count; domain-side
// lookup failures and DB errors are recorded/counted but never halt the run.
const DEGRADED_STREAK_LIMIT = 10;

// How much of a run has to come back with every grade-critical lookup failed
// before we blame ourselves rather than the domains. On 2026-09-17 production
// recorded 143 of 150 domains that way (95%) and the same portfolio came back
// 150/150 clean the next night — 143 unrelated domains do not break and heal
// together. A genuinely broken slice of a portfolio is far smaller: the
// standing DNS_TIMEOUT set is ~10 domains of ~360.
const UNVERIFIABLE_RUN_FRACTION = 0.5;

// Below this many domains a fraction is not evidence: a two-domain run where
// both are broken is 100% and means nothing.
const UNVERIFIABLE_RUN_MINIMUM = 20;

// Entry point for the scheduled() handler. Runs the rescan pipeline across
// due domains in bounded batches, up to the per-invocation ceiling. Failures
// on individual domains are caught and counted — one domain's DNS timeout must
// not stop the rest.
//
// batchSize default is 5: each scan fires ~6 concurrent DNS queries, so
// 5 × 6 = ~30 concurrent lookups per batch — well within the workerd
// node:dns polyfill's capacity. The original value of 25 (~150 concurrent
// lookups) overwhelmed the resolver and caused every query in the batch to
// time out, producing a false-fail cascade across all monitored domains.
// See: https://github.com/schmug/dmarcheck/issues/240
//
// batchSize bounds CONCURRENCY; MAX_DOMAINS_PER_RUN bounds CUMULATIVE work.
// #240 fixed the first and left the second — keep both.
export async function runDueRescans(deps: RescanDeps): Promise<RescanResult> {
  const batchSize = deps.batchSize ?? 5;
  const maxDomains = deps.maxDomainsPerRun ?? MAX_DOMAINS_PER_RUN;
  const streakLimit = deps.degradedStreakLimit ?? DEGRADED_STREAK_LIMIT;
  const due = await getDueDomains(deps.db, deps.now);
  const budgeted = due.slice(0, maxDomains);
  if (due.length > maxDomains) {
    Sentry.captureMessage(
      `Rescan over cap: ${due.length} domains due, cap is ${maxDomains} — raise MAX_DOMAINS_PER_RUN before Pro users miss a night`,
      "warning",
    );
  }
  let scanned = 0;
  let alertCount = 0;
  let errors = 0;
  let processed = 0;
  let degradedStreak = 0;
  const held: HeldScan[] = [];

  Sentry.addBreadcrumb({
    category: "cron.rescan",
    message: `Starting rescan: ${due.length} due, ${budgeted.length} this run, batchSize=${batchSize}`,
    data: { total: due.length, thisRun: budgeted.length, batchSize },
    level: "info",
  });

  for (let i = 0; i < budgeted.length; i += batchSize) {
    const batch = budgeted.slice(i, i + batchSize);
    Sentry.addBreadcrumb({
      category: "cron.rescan",
      message: `Batch ${Math.floor(i / batchSize) + 1}: scanning ${batch.map((d) => d.domain).join(", ")}`,
      data: {
        batchIndex: Math.floor(i / batchSize),
        domains: batch.map((d) => d.domain),
      },
      level: "info",
    });
    const outcomes = await Promise.allSettled(
      batch.map((d) => rescanOne(deps, d)),
    );
    processed += batch.length;
    for (const outcome of outcomes) {
      // A rejection here is a DB / webhook failure, not a DNS one (scan() is
      // wrapped in rescanOne's try, and settle() means it does not reject for
      // analyzer reasons). It must not trip the DNS circuit breaker — one bad
      // row would otherwise halt the whole rescan.
      if (outcome.status === "rejected") {
        errors += 1;
        Sentry.captureException(outcome.reason);
        continue;
      }
      if (outcome.value.error) {
        errors += 1;
        Sentry.captureException(outcome.value.error);
        continue;
      }
      if (outcome.value.degraded) {
        // Only a deferral — i.e. we could not issue the query at all — counts
        // toward the breaker. Domain-side faults are recorded, not deferred,
        // so they can never halt a run.
        errors += 1;
        degradedStreak += 1;
        continue;
      }
      degradedStreak = 0;
      if (outcome.value.held) {
        held.push(outcome.value.held);
        continue;
      }
      scanned += 1;
      alertCount += outcome.value.alerts;
    }
    if (degradedStreak >= streakLimit) {
      Sentry.addBreadcrumb({
        category: "cron.rescan",
        message: `Stopping run: ${degradedStreak} consecutive domains could not be resolved — outbound budget likely exhausted`,
        data: { processed, remaining: due.length - processed, degradedStreak },
        level: "error",
      });
      break;
    }
  }

  // Retry every held domain once, one at a time, before adjudicating. The
  // batch phase runs batchSize × ~52 lookups concurrently behind the
  // per-invocation connection limit, and DNS_TIMEOUT_MS starts at call time,
  // not when the fetch opens a connection — so slow lookups (DANE) can push
  // grade-critical ones past it. Alone, the same domain usually verifies. Only
  // domains still held afterwards count toward the run-level verdict.
  const retrying = held.splice(0, held.length);
  let recovered = 0;
  if (retrying.length > 0) {
    for (const entry of retrying) {
      let outcome: Awaited<ReturnType<typeof rescanOne>>;
      try {
        outcome = await rescanOne(deps, entry.domain);
      } catch (err) {
        errors += 1;
        Sentry.captureException(err);
        continue;
      }
      if (outcome.error) {
        errors += 1;
        Sentry.captureException(outcome.error);
      } else if (outcome.degraded) {
        errors += 1;
      } else if (outcome.held) {
        held.push(outcome.held);
      } else {
        recovered += 1;
        scanned += 1;
        alertCount += outcome.alerts;
      }
    }
    Sentry.addBreadcrumb({
      category: "cron.rescan",
      message: `Sequential retry of held scans: ${recovered} of ${retrying.length} recovered`,
      data: { retried: retrying.length, recovered },
      level: "info",
    });
  }

  // Adjudicate the held scans (#752). If enough of the run looks that way the
  // fault is ours: discard them, so those domains keep their last known grade
  // and stay due for the next run instead of being overwritten with a grade
  // that describes our resolver. Otherwise they are findings about those
  // domains and are recorded as before — still never alerted on or sent to a
  // webhook, since rescanOne suppresses both for any scan with a lookup_error.
  // Forced scans are written either way (MAX_DEFERRAL_SECONDS backstop).
  const runLevelFailure =
    processed >= UNVERIFIABLE_RUN_MINIMUM &&
    held.length / processed > UNVERIFIABLE_RUN_FRACTION;
  const toRecord = runLevelFailure ? held.filter((e) => e.forced) : held;
  if (runLevelFailure) {
    const discarded = held.length - toRecord.length;
    errors += discarded;
    Sentry.captureMessage(
      `Discarding ${discarded} of ${processed} scans: every grade-critical lookup failed across the run, so the fault is ours, not the domains'`,
      "error",
    );
  }
  for (const entry of toRecord) {
    // Same rule as the batch loop: a DB error is counted, never halts the run.
    try {
      await recordScan(deps.db, {
        domainId: entry.domain.id,
        grade: entry.result.grade,
        scoreFactors: entry.result.breakdown.factors,
        protocolResults: entry.result.protocols,
        scannedAt: deps.now,
      });
      scanned += 1;
    } catch (err) {
      errors += 1;
      Sentry.captureException(err);
    }
  }

  const skipped = due.length - processed;

  Sentry.addBreadcrumb({
    category: "cron.rescan",
    message: `Rescan complete: scanned=${scanned}, alerts=${alertCount}, errors=${errors}, skipped=${skipped}, recovered=${recovered}`,
    data: { scanned, alerts: alertCount, errors, skipped, recovered },
    level: errors > 0 ? "warning" : "info",
  });

  return { scanned, alerts: alertCount, errors, skipped, recovered };
}
