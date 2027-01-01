import { PRO_WATCHLIST_CAP } from "../shared/limits.js";
import { generateCreature } from "./components.js";
import { page } from "./html.js";
import { learnCta } from "./learn.js";

export const MSPS_MODIFIED = "2026-12-24";

export function renderMspsPage(): string {
  const body = `<main class="breakdown">
  <div class="report-nav">
    <a href="/">${generateCreature("sm")} Home</a>
  </div>

  <h1 class="rubric-title">DMARC, SPF and DKIM monitoring for your client domains</h1>
  <p class="rubric-intro">Give me up to ${PRO_WATCHLIST_CAP} client domains. I check their DNS records every night and email you when a grade drops. It costs <strong>$9/mo</strong> for all ${PRO_WATCHLIST_CAP}.</p>

  <div class="bd-card">
    <div class="bd-card-title">How it works</div>
    <div class="bd-card-body">
      <ol class="learn-steps">
        <li><strong>Paste your client list.</strong> Bulk scan takes one domain per line, grades them while you wait and adds them to your watchlist.</li>
        <li><strong>See who needs work.</strong> The dashboard lists every domain with its grade. Open one to see what is wrong and how to fix it.</li>
        <li><strong>Get an email when something breaks.</strong> A client switches mail vendor, or someone edits DNS and drops a record. The email names the domain, gives the old and new result, and links to a page showing what failed and how to fix it.</li>
        <li><strong>Show the client.</strong> Export every domain and its latest result to CSV for your own reports, or send a link to the public report for one domain.</li>
      </ol>
      <p class="tier-text">Each night's grades can also go to Slack, Google Chat or your own webhook.</p>
      <div style="text-align:center;margin-top:1.25rem;margin-bottom:0.5rem">
        <a href="/dashboard/billing/subscribe" class="rubric-cta">Start Pro &mdash; $9/mo</a>
      </div>
      <p class="tier-text" style="text-align:center;font-size:0.9em">Cancel anytime. Refunds within 30 days. <a href="/pricing">Full plan details</a></p>
    </div>
  </div>

  <div class="bd-card">
    <div class="bd-card-title">What to know before you sign up</div>
    <div class="bd-card-body">
      <ul>
        <li>I read public DNS records and the policy files they point to. I don't process DMARC aggregate (RUA) reports, so I can't list every service sending as a client's domain.</li>
        <li>There is one login per account, and alert emails go to that account's address.</li>
        <li>Reports carry the dmarcheck name. There is no white-label version.</li>
        <li>A domain with no DMARC record, or with <code>p=none</code>, gets an F. <a href="/learn/dmarc-p-none">Why p=none fails</a>.</li>
      </ul>
    </div>
  </div>

  ${learnCta("Try a client's domain")}
  <p class="tier-text" style="margin-top:12px">Scans are free and need no account. A free account watches 3 domains. I check the ones you add weekly, and the one from your sign-up address monthly.</p>
</main>`;

  return page({
    title: "DMARC monitoring for MSPs and agencies — dmarcheck",
    path: "/for/msps",
    description: `Monitor DMARC, SPF and DKIM on up to ${PRO_WATCHLIST_CAP} client domains for $9/mo. Nightly checks, an email when a grade drops, bulk scan and CSV export.`,
    body,
  });
}
