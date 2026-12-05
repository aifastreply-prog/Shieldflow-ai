# 🛡️ ShieldFlow AI — Phase 5 (v0.5.0)

Safe, passive website security monitoring for Canadian small businesses (CAD pricing).

**Works today:** login & roles · website ownership attestation (+ optional DNS/file verification) ·
safe scanner (HTTPS, TLS certificate, HTTP→HTTPS redirect, security headers, server version
leaks, cookie flags, uptime/response time) · findings with plain-language fixes · 0–100 score ·
human-approval queue · HTML reports · audit log · admin business dashboard (CAD) · REST API.

**Added in Phase 2:** Email Security (SPF/DKIM/DMARC via public DNS, graded A–F) · Vulnerability
Management (status, owner, due dates, history, re-scan verification) · Risk Management (likelihood ×
impact register, heat map, approval-gated suggestions) · daily/weekly scheduled scans · delete your
website · refresh keeps you logged in.

**Added in Phase 3:** seven agents in a controlled, recorded workflow (DATA COLLECTION → ANALYSIS →
RISK DECISION → HUMAN APPROVAL → REPORT) that can only *propose* actions · optional AI (free Gemini or
Groq key, or any OpenAI-compatible endpoint) with PII removal, prompt-injection hardening, JSON-schema
checks and caps · **rule-based mode with no key, clearly labelled** · Security Assistant chatbot (your
data only, refuses harmful requests) · Threat Intelligence from the free CISA KEV feed · executive
summary in reports · follow-up tasks and email *drafts* that wait for approval (never sent).

**Added in Phase 4:** plans with enforced limits (Starter CA$29, Professional CA$79, Business CA$149,
Enterprise custom) · 14-day free trial · subscriptions (trialing / active / past due / paused / canceled),
upgrade with proration, downgrade at period end, cancellation with reason + confirmation · **payments
in Stripe TEST mode, or a clearly labelled "Simulated payment (no Stripe key)"** — live keys are
refused unless you set `ALLOW_LIVE_PAYMENTS=true` · signed, idempotent Stripe webhook + "Sync from
Stripe" for Streamlit hosting · invoices in CAD with optional HST/GST · real revenue dashboard (MRR,
ARR, churn, revenue, expenses, profit) · My Account (profile, password, JSON data export, deletion
request) · admin customer management (suspend, one-time reset code, plan changes via approval) ·
renewal reminder *drafts* (never sent).

**Added in Phase 5 — all 10 modules now have a working core:**
* **Compliance readiness (SOC 2 / ISO 27001)** — 20 + 20 controls you mark (with owner and evidence notes), a
  readiness %, and supporting evidence pulled from your scans, email checks, vulnerabilities, risks, incidents and
  cloud answers. **Self-assessment only — not a certification or an audit.**
* **Cloud Security** — credential-free posture questionnaire (MFA, public buckets, backups, logging…) with a score
  and fixes, plus an optional check that a public storage URL *you own* is not publicly listable (one anonymous GET
  through the same SSRF-safe fetcher). **Connecting cloud accounts by API: coming soon.** No cloud keys, ever.
* **Incident Management** — create, assign and track incidents (severity, status, timeline); critical scan
  findings become incident *suggestions* that need your approval; guidance-only playbooks (incl. PIPEDA breach steps).
* **Security Reports & Analytics** — score trends and history, per-customer scores (admin), executive and technical
  **PDF** reports, CSV exports, weekly/monthly **scheduled reports**.
* **Reporting + Business Automation agents** — build scheduled reports and renewal/trial reminder drafts; every
  delivery waits in the approval queue, then goes to a **simulated outbox**. Real email only if the admin sets
  `EMAIL_SENDING_ENABLED=true` + SMTP settings (off by default), and still only after approval.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

```bash
pip install -r requirements.txt
cp .env.example .env        # set ADMIN_EMAIL, ADMIN_PASSWORD, SECRET_KEY
streamlit run app.py        # dashboard on http://localhost:8501
python -m pytest -q         # run the tests
uvicorn api.main:app --port 8000   # optional REST API, docs at /docs
```

On an Android phone: follow **[docs/ANDROID_SETUP.md](docs/ANDROID_SETUP.md)**.
Results: **[docs/PHASE1_REPORT.md](docs/PHASE1_REPORT.md)** · **[docs/PHASE2_REPORT.md](docs/PHASE2_REPORT.md)** · **[docs/PHASE3_REPORT.md](docs/PHASE3_REPORT.md)** · **[docs/PHASE4_REPORT.md](docs/PHASE4_REPORT.md)** · **[docs/PHASE5_REPORT.md](docs/PHASE5_REPORT.md)**.

## Project layout

```
app.py                  Streamlit dashboard (the one command you run)
api/main.py             FastAPI REST API (same core logic)
shieldflow/             core package
  config.py             settings from environment variables
  db.py                 SQLite schema + plans (CAD cents)
  auth.py               bcrypt passwords, roles, sessions, lockout
  url_safety.py         strict URL / IP validation (anti-SSRF)
  scanner.py            safe fetcher (pinned IP, redirects re-checked, timeouts, size cap) + TLS cert
  analysis.py           findings + risk score
  workflow.py           DATA COLLECTION → ANALYSIS → RISK DECISION → HUMAN APPROVAL → REPORT
  websites.py           add website, attestation, domain verification
  ratelimit.py          scan limits + login limiter
  reports.py            HTML report
  stats.py              business dashboard numbers
  audit.py              audit log
  modules.py            the 10 modules and their honest status
  email_security.py     SPF / DKIM / DMARC / MX checks (Phase 2)
  vulns.py              vulnerability records + history (Phase 2)
  risk.py               risk register, heat map, suggestions (Phase 2)
  scheduler.py          daily/weekly scans + background checker (Phase 2)
  llm.py                optional AI layer: providers, caps, PII removal, schema checks (Phase 3)
  threat_intel.py       CISA KEV feed, cache, software matching (Phase 3)
  agents/               7 agents, WorkflowBus (stage order + approval gate), chatbot, drafts (Phase 3)
  plans.py              plan limits + checks (Phase 4)
  billing.py            subscriptions, lifecycle, invoices, cancellation, refunds-as-approvals (Phase 4)
  payments.py           simulated provider, Stripe test mode, live-key guard, webhook, sync (Phase 4)
  tax.py                HST/GST by province, off by default (Phase 4)
  accounts.py           profile, reset codes, suspend, export, deletion, admin plan changes (Phase 4)
  compliance.py         SOC 2 / ISO 27001 readiness checklist + automatic evidence (Phase 5)
  cloud.py              cloud posture questionnaire + public storage URL check (Phase 5)
  incidents.py          incidents, timeline, playbooks, approved suggestions (Phase 5)
  analytics.py          trends, score history, PDF (fpdf2) + CSV reports (Phase 5)
  outbox.py             approved emails: simulated by default, optional SMTP (Phase 5)
  agents/reporting.py   report schedules + daily automation through the agent workflow (Phase 5)
tests/                  pytest suite (318 tests)
docs/                   architecture, Android guide, phase reports
```

## Safety rules built in

Only sites you own or have written permission for · private/internal addresses refused (also
after DNS and on every redirect) · rate limits & timeouts · no exploitation, brute force or
crawling · nothing changes or is sent without human approval (email is a simulated outbox unless the admin
turns real sending on) · AI can only propose, never act · no cloud credentials are ever requested or stored ·
compliance results are labelled as a self-assessment, never a certification ·
no real money without your explicit switch (`ALLOW_LIVE_PAYMENTS=true`); ShieldFlow never refunds or moves money ·
scanned website text is treated as untrusted data · everything important is audit-logged.
