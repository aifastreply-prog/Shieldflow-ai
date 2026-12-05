# ShieldFlow AI — Phase 2 Report

Date: 4 December 2026 · Version 0.2.0

## What was built

Three modules moved from *Coming soon* to **Working** (now 4 of 10 working):

* **Email Security (module 7)** — reads public DNS only (no mail is sent, no mail server is touched):
  MX (including "null MX"), SPF (missing, duplicates, `+all`, `?all`, `~all`, no ending rule,
  more than 10 top-level lookups, `ptr`), DMARC (missing, duplicates, invalid or `p=none`, `pct`
  below 100, no reports `rua`, `sp=none`), DKIM at 18 common selectors plus up to 5 of the
  customer's own (missing, revoked, weak 1024-bit). Domains that send no email (`v=spf1 -all` or
  null MX) aren't penalised for having no DKIM. Grade A–F, plain-English fixes, stored per check.
  Only the host name of a website the customer registered (or the same without `www.`) can be
  checked; 60-second cool-down per site.
* **Vulnerability Management (module 4)** — every failing website/email check becomes a tracked
  record: status (open, in progress, accepted risk, fixed, verified), owner, due date by severity
  (critical 3 days, high 14, medium 30, low 90), full history. Only a re-scan can set **verified**;
  issues that come back are re-opened. Scans that couldn't reach the site (or DNS failures) never
  mark anything verified. Approving a fix plan in Approvals → in progress; rejecting → accepted risk.
* **Risk Management (module 9)** — risk register (likelihood × impact = 1–25; Low/Medium/High/
  Critical), treatment, owner, status, 5×5 colour heat map. Scans *suggest* risks (one per
  critical/high vulnerability, one grouped per site for medium issues). Suggestions are approval
  requests; nothing enters the register until a person approves. No duplicates on re-scans.
* **Scheduled scans** — per site off / daily / weekly. Background checker inside the app (every
  5 min), "Run due scans now" admin button, `POST /api/admin/run-due-scans`, and an optional
  token-protected `POST /api/cron/run-due-scans` (disabled unless `CRON_TOKEN` is set). Same rate
  limits as manual scans; a blocked run is postponed 30 minutes. A website that had an email
  check also gets its email re-checked.
* **Dashboard/API** — module list and sidebar updated; new pages 📧 Email Security,
  🛠️ Vulnerabilities, ⚖️ Risk Register; admin dashboard shows active/overdue/verified
  vulnerabilities, open and high+critical risks, email checks with grade D/F, scheduled sites.
  13 new API endpoints with owner/admin checks.
* **Phase 1 gaps fixed** — delete your own website (type its name to confirm, one transaction,
  audit-logged; risks are kept but unlinked); a page refresh no longer logs you out (random
  session token in a `SameSite=Strict` cookie, only its HMAC stored; logout/password change revoke it).
* Existing Phase 1 databases are upgraded automatically (tested).

## How it was tested (actually run)

1. **`python -m pytest -q` → `172 passed, 0 failed`** on Python 3.13, and again `172 passed`
   after unpacking the final zip into a clean Python 3.12 environment installed from requirements.txt.
   Per file: URL safety 80 · email security 32 · Phase 2 tracking (vulns, risks, scheduler, delete,
   migration) 15 · scanner 17 · auth & isolation 13 · workflow & rate limits 7 · API 4 · dashboard 4.
   DNS and websites are always faked in the tests.
2. **Real email-security checks** with real public DNS. The build machine's own DNS returns no TXT
   or MX answers (it is filtered), so these used the shipped DNS-over-HTTPS resolver
   (`EMAIL_DNS_MODE=doh`): `example.com` → **grade A (96)**: `v=spf1 -all`, DMARC `p=reject`,
   null MX, DKIM correctly "not needed", one low finding (no DMARC reports). Parser cross-checks:
   `cloudflare.com` → DKIM keys found at `k1`, `mandrill`, `s1` (one flagged 1024-bit);
   `google.com` → `~all` flagged low and the `20230601` selector correctly recognised as revoked.
   **Not verified here:** the normal system-DNS path against real records (the box's DNS is
   filtered); it is covered by tests with fake DNS.
3. **Real end-to-end flow** (example.com, via the same sandbox workaround as Phase 1): scan →
   8 vulnerability records with due dates → marked CSP "fixed" → re-scan correctly **re-opened**
   it (site unchanged) → risk suggestion approved → risk in register and heat map → scheduled run
   did scan + email re-check and set next run +1 day → admin counts correct → website deleted
   (vulns removed, risk kept) → audit log has every step.
4. **Real browser test** (headless Google Chrome, phone-sized screen) against `streamlit run app.py`:
   logged in → `sf_session` cookie set → **page refresh stayed logged in** → logged out →
   refresh showed the login page.
5. **Background scheduler in the running Streamlit server:** a site set to daily was scanned
   automatically ~20 s later (`schedule.run` in the audit log, next run +1 day).
6. **API server** (`uvicorn api.main:app`): `/health`, modules show 4 Working, create risk
   (score 15, High), heat map, vulnerabilities, admin run-due-scans, cron endpoint returns 404
   when no token is set.

## Limitations (honest)

* Still not tested inside Replit, Codespaces or on a real phone.
* Scheduled scans only run while the app is awake; free Codespaces stop when idle, Replit and
  Streamlit Cloud apps sleep. Catch-up happens when the app wakes or via the button/endpoint.
* DKIM can only be found at common selector names or ones the customer enters — "not found" is
  not proof it's missing (the finding says so).
* SPF lookup counting is top level only (nested includes aren't followed).
* Website vulnerability verification needs the check to *pass* on re-scan; a cookie that simply
  disappears is verified only if the page was reached.
* Login cookie is set by JavaScript (not HttpOnly) — acceptable for this prototype because all
  site-supplied text is escaped; a proper login service comes with production hosting.
* No billing, emails, or AI yet. SQLite only — not for public hosting with real customer data.

## Next exact step

Update your codespace with the new zip (docs/ANDROID_SETUP.md → "Already ran Phase 1?"), run
`python -m pytest -q` (expect `172 passed`), check your own website and email domain, then say
**"Start Phase 3"** → the AI agent system (AI assistant that explains findings, Threat
Intelligence agent from free public feeds, AI report summaries), keeping human approval.
