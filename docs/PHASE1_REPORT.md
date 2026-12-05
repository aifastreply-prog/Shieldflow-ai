# ShieldFlow AI — Phase 1 Report

Date: 3 December 2026 · Version 0.1.0

## What was built

A working MVP you can run with one command (`streamlit run app.py`):

* **Accounts & security:** registration, login, bcrypt password hashing, `admin` / `customer`
  roles, first admin created from `ADMIN_EMAIL` / `ADMIN_PASSWORD`, 8-hour sessions, login
  lockout after 5 failures, password change, customers only ever see their own data.
* **Website authorization:** a site can only be added after ticking the ownership / written
  permission statement (stored with a UTC timestamp and audit-logged). Optional domain
  verification by DNS TXT record or `/.well-known/shieldflow-verify.txt`.
* **Safe scanner (Website Security Monitoring — the 1 live module):** strict URL checks
  (http/https, ports 80/443, no credentials, no raw/disguised IPs, no local names, all DNS
  answers must be public IPv4/IPv6), every redirect re-checked (max 5), connection pinned to the
  checked IP, timeouts, 1 MB cap, honest User-Agent, per-customer rate limit and per-site
  cool-down. Checks: HTTPS, TLS certificate validity/expiry/version, HTTP→HTTPS redirect, HSTS,
  CSP, X-Frame-Options/frame-ancestors, X-Content-Type-Options, Referrer-Policy,
  Permissions-Policy, server/framework version leaks, cookie Secure/HttpOnly/SameSite,
  availability and response time.
* **Findings & risk:** each finding has a severity, plain-language explanation, fix and
  evidence; each scan gets a 0–100 score and a risk level.
* **Controlled workflow:** DATA COLLECTION → ANALYSIS → RISK DECISION → HUMAN APPROVAL → REPORT,
  each stage logged per scan. Medium/high/critical issues become approval requests; approving
  only records the decision (nothing is changed automatically).
* **Reports:** downloadable HTML report per scan.
* **Audit log** (admin only) and **Business Dashboard** in CAD: customers, paid subscriptions
  (0 — billing not built), real MRR (CA$0.00), projected MRR from selected plans, expenses
  (from `MONTHLY_EXPENSES_CAD`), estimated profit, security alerts, monitoring status,
  vulnerability records, pending approvals, reports, agent activity.
* **All 10 modules in the sidebar**; 9 clearly labelled **Coming soon**.
* **REST API** (FastAPI) with the same logic, `/health`, `/docs`.

## How it was tested (actually run on the build machine)

1. **Automated tests — `python -m pytest -q` → `124 passed`** (Python 3.13.5; also
   `124 passed` in a clean Python 3.12 environment installed from `requirements.txt`).
   * 80 URL-safety tests: bad schemes, credentials in URL, odd ports, localhost/.local/.internal/
     metadata names, private/loopback/link-local/CGNAT/reserved IPv4 and IPv6, IPv4-mapped IPv6,
     6to4, NAT64, decimal `2130706433`, hex `0x7f000001`, octal `0177.0.0.1`, short `127.1`,
     domains that resolve to private IPs, mixed public+private DNS answers, malformed input.
   * 17 scanner tests (network fully mocked): safe redirects, redirect to `169.254.169.254`,
     to a domain resolving to `10.x`, to localhost/odd port/`file://`/credentials, to IPv6
     internal, redirect loops capped at 5, timeouts, header and cookie analysis, certificate
     expiry levels, site down / server error, risk levels.
   * 13 auth & isolation tests: bcrypt hashes, password rules, duplicate email, lockout,
     admin bootstrap, session tokens (hashed, revocable), attestation required, customer A
     cannot read B's websites/scans/findings/reports/agent runs, admin-only audit & stats,
     honest MRR, password change.
   * 7 workflow & rate-limit tests: full 5-stage workflow, approvals (owner/admin only, no
     double decisions), per-user scan limit, per-site cool-down, DNS & file verification.
   * 3 API tests (FastAPI TestClient): health, modules, plans in CAD cents, register/login,
     role checks (403), cross-customer 404s, private IP rejected (400), logout revokes token.
   * 4 dashboard tests (Streamlit's headless AppTest): login page, wrong password, admin clicks
     through every page and every module, customer view with real scan data, clicking
     **Approve**, admin metrics in CAD, and proof that HTML from a scanned site is escaped.
2. **Real servers started:** `streamlit run app.py` → `/_stcore/health` answered `ok`, page
   HTTP 200. `uvicorn api.main:app` → `/health` returned `{"status":"ok"}`, admin login + 
   `/api/admin/stats` worked, `/docs` HTTP 200, adding `http://169.254.169.254/` returned 400.
3. **Real end-to-end scan of https://example.com** (public demonstration domain, one page):
   status `completed`, HTTP 200, ~90 ms, score **54/100, risk Moderate**; found missing HSTS,
   CSP, HTTP→HTTPS redirect (medium) and four missing low-severity headers; certificate valid
   (expires 2027-02-22); 3 approval requests created, one approved; 5 agent stages logged;
   HTML report generated; audit log recorded each step.
   *Note:* the build machine's network sandbox answers every DNS lookup with `198.18.0.1`
   (a non-public range), which ShieldFlow correctly refuses. For this one test the harness
   validated against the real public DNS answer (via DNS-over-HTTPS) and routed the connection
   through the sandbox; the shipped code was not changed. On Replit/Codespaces normal DNS is used.

## Limitations (honest)

* **Not tested inside Replit, Codespaces or on a phone** — tested on Linux with the same
  commands. The `.replit` and `.devcontainer` files follow those services' documented formats.
* Replit's free Starter plan closed to new users in November 2026; GitHub Codespaces is the
  free route (≈60 h/month).
* No billing, invoices, renewal reminders or cancellation flow yet (Phase 4). No email sending.
* Scans are manual (no schedule yet). Passive one-page checks — not a penetration test.
* "Agents" are deterministic Python rules, not AI.
* SQLite: fine for a prototype, **not** for public hosting with real customer data (files can
  be wiped on redeploy). PostgreSQL comes in Phase 6.
* Login lockout is kept in memory (resets on restart). Streamlit sessions live in the browser
  tab; refreshing the page logs you out.
* Removing websites/accounts and admin user management are not built yet.
* Domain verification is optional; attestation is the minimum gate.

## Next exact step

Run it on your phone with **docs/ANDROID_SETUP.md** (Codespaces route), confirm
`124 passed`, scan your own site, then say **"Start Phase 2"** → Email Security (SPF/DKIM/DMARC),
Vulnerability & Risk Management pages, and scheduled re-scans.
