# ShieldFlow AI — Architecture (updated Phase 5, v0.5.0)

ShieldFlow AI is a Canadian cybersecurity SaaS for small businesses, freelancers and startups.
Prices are in CAD. This document covers the **whole planned platform** and is honest about
what works today.

## 1. Big picture

```
 Browser (Android Chrome)
        │
        ▼
 ┌──────────────────────┐      ┌──────────────────────┐
 │ Streamlit dashboard  │      │ FastAPI REST API     │  (same logic, optional 2nd process)
 │ app.py               │      │ api/main.py          │
 └──────────┬───────────┘      └──────────┬───────────┘
            └──────────────┬──────────────┘
                           ▼
              shieldflow/  (core Python package, fully tested)
   auth · websites · url_safety · scanner · analysis · workflow
   ratelimit · reports · stats · audit · modules · config
   email_security · vulns · risk · scheduler            (Phase 2)
   agents/ (7 agents + bus) · llm · threat_intel        (Phase 3)
   plans · billing · payments · tax · accounts          (Phase 4)
   compliance · cloud · incidents · analytics · outbox
   agents/reporting (schedules + daily automation)      (Phase 5)
                           │
                           ▼
            SQLite (data/shieldflow.db)  →  PostgreSQL in production (Phase 6)
```

* **One process is enough** on Replit/Codespaces: `streamlit run app.py`. The dashboard calls the
  core package directly. The API (`uvicorn api.main:app`) uses the very same functions.
* **Secrets** come from environment variables (`.env.example`) or, on Streamlit Community Cloud,
  from `st.secrets` (copied into the environment at start-up; env vars win if both are set). A random `SECRET_KEY` is
  generated into `data/secret_key.txt` if none is set.

## 2. The 10 modules — honest status

| # | Module | Status | Planned |
|---|--------|--------|---------|
| 1 | Website Security Monitoring | **Working** (Phase 1; daily/weekly schedule added in Phase 2) | — |
| 2 | AI Cybersecurity Chatbot | **Working** (Phase 3; rule-based answers without a key, AI with a free key) | — |
| 3 | Threat Intelligence | **Working** (Phase 3; CISA KEV, name-level matching) | Canadian Cyber Centre advisories: later |
| 4 | Vulnerability Management | **Working** (Phase 2) | — |
| 5 | Compliance Automation (SOC 2 / ISO 27001 readiness) | **Working** (Phase 5; self-assessment, NOT a certification/audit) | — |
| 6 | Cloud Security Monitoring | **Working** (Phase 5; questionnaire + public storage URL check) | Cloud account API connections: coming soon |
| 7 | Email Security (SPF, DKIM, DMARC) | **Working** (Phase 2) | — |
| 8 | Incident Management | **Working** (Phase 5; approval-gated suggestions, guidance-only playbooks) | — |
| 9 | Risk Management | **Working** (Phase 2) | — |
| 10 | Security Reports & Analytics | **Working** (Phase 5; trends, PDF/CSV, scheduled reports via approval + simulated outbox) | Branded/white-label PDFs: later |

### Phase 2 modules in short

* **Email Security** (`email_security.py`): reads public DNS only — MX (incl. RFC 7505 null MX), SPF
  (missing / multiple / `+all` / `?all` / `~all` / no ending rule / >10 top-level lookups / `ptr`),
  DMARC (missing / multiple / invalid or `p=none` / `pct` < 100 / no `rua` / `sp=none`), DKIM at
  18 common selectors + up to 5 of the customer's own (missing, revoked, 1024-bit). Domains sending
  no email (`v=spf1 -all` or null MX) are not penalised for missing DKIM. Graded A–F. Only the
  registered website's host name (or the same without `www.`) can be checked. 60 s cool-down per
  site. Resolver: system DNS by default; `EMAIL_DNS_MODE=doh` uses Cloudflare DNS-over-HTTPS for
  hosts with filtered DNS.
* **Vulnerability Management** (`vulns.py`): each failing check (website or email) becomes one
  record per site+check. Status open → in_progress → fixed → **verified** (verified only by a later
  scan that no longer sees it) or accepted_risk. Due dates: critical 3 days, high 14, medium 30,
  low 90. Fixed/verified issues that reappear are re-opened. Full history per record.
  Approving a Phase 1 fix plan moves the record to in_progress; rejecting it → accepted_risk.
  A scan that could not reach the site (or a DNS failure) never marks anything verified.
* **Risk Management** (`risk.py`): register with likelihood × impact (1–25; Low 1–4, Medium 5–9,
  High 10–16, Critical 20–25), treatment, owner, status, 5×5 heat map. The Security Monitoring
  Agent *suggests* risks (one per critical/high vulnerability, one grouped per site for medium
  issues); a suggestion is an approval request and only enters the register when a person approves.
* **Scheduler** (`scheduler.py`): per-site off/daily/weekly. A background thread checks every
  5 minutes (configurable) while the app is awake; admin button and `POST /api/admin/run-due-scans`
  catch up after the host slept; optional `POST /api/cron/run-due-scans` with a `CRON_TOKEN`
  secret for an external pinger. Same rate limits as manual scans (postponed 30 min if hit).
* **Small fixes:** delete your own website (type its name to confirm; audit-logged; risks kept but
  unlinked); page refresh keeps you logged in (random session token in a `SameSite=Strict`
  cookie; server stores only its HMAC; logout and password change revoke it).

Also working since Phase 1 (supporting features): login/registration with roles, website ownership
attestation + optional DNS/file verification, findings, human-approval queue, audit log,
admin business dashboard (CAD), agent-activity log. Billing, plans, invoices and accounts: Phase 4 (section 3b).

## 3. Agent system and controlled workflow (Phase 3)

```
DATA COLLECTION ──► ANALYSIS ─────────────► RISK DECISION ──► HUMAN APPROVAL ─────────► REPORT
 Website Analysis    Vulnerability Tracking   Security          Security Monitoring +    Reporting
 Agent               + Threat Intelligence    Monitoring Agent  Business Automation      Agent
                                                                (PROPOSE only; a PERSON
                                                                 decides later)
                 Customer Support Agent (chatbot) runs on request, read-only
```

Code: `shieldflow/agents/` — `base.py` (Agent class), `bus.py` (WorkflowBus), `roles.py`
(six workflow agents), `support.py` (chatbot), `automation.py` (admin reminder drafts).

| Agent | Role | Permitted actions (none destructive) |
|-------|------|--------------------------------------|
| Website Analysis | Fetch ONE public page (HTTPS+HTTP) and the TLS certificate of a verified site | fetch_public_page, read_tls_certificate |
| Vulnerability Tracking | Findings → tracked vulnerability records; verifies fixes on re-scan | write_findings, update_vulnerability_records |
| Threat Intelligence | Software seen in headers → CISA KEV catalog lookup | read_public_threat_feed, write_threat_matches |
| Security Monitoring | Score, risk level, which items need a human; proposes fix plans and risks | compute_score, propose:remediation_plan, propose:add_risk |
| Business Automation | Follow-up tasks, weekly re-scan offer, email drafts | propose:follow_up_task, propose:enable_schedule, propose:email_draft |
| Reporting | HTML report + executive summary (AI or rule-based, labelled) | write_report |
| Customer Support | Security Assistant chatbot over the customer's own data | read_own_security_data, write_chat_history |

**How the controls are enforced (in code, and tested):**
* Every scan is a **run** (`workflow_runs`) with five **stage records** (`workflow_stages`), every
  agent-to-agent hand-off is a **message** (`agent_messages`), every agent step is in the
  **activity log** (`agent_runs`), and start/finish/decisions/blocks go to the **audit log**.
* `WorkflowBus.enter()` only accepts the next stage — no skipping, repeating, or finishing early.
* `WorkflowBus.propose()` is the only way to ask for anything outside the app. It works **only in the
  HUMAN APPROVAL stage**, only for 5 known types (fix plan, add risk, follow-up task, enable schedule,
  email draft) and only if that agent's permitted actions include it. Any other attempt raises
  `GateViolation` and is audit-logged as `agent.blocked_action`. `external_action()` always refuses.
* Proposals execute only when a signed-in owner/admin approves (`decide_approval`). The executor is
  internal only: add a risk, set a scan schedule, mark a task. **Email drafts are never sent** — the
  person copies and sends them. Runs show `awaiting_approval` until every item is decided.

### AI layer (`shieldflow/llm.py`)

* Optional and provider-agnostic: `LLM_PROVIDER` = `gemini` (Google AI Studio free tier),
  `groq` (free tier) or `openai_compatible` (+ `LLM_BASE_URL`, must be https); `LLM_API_KEY`;
  `LLM_MODEL` (defaults: `gemini-3.5-flash-lite`, `openai/gpt-oss-20b`; both on the free tiers as checked 4 Dec 2026).
* Caps: 20 s timeout, 8,000 input characters, `LLM_MAX_OUTPUT_TOKENS` (1024, max 2000),
  `LLM_CALLS_PER_HOUR` per customer (20), `LLM_DAILY_CAP` for the whole app (200). Every call is
  logged in `llm_calls` (no prompt text stored).
* PII removal before sending: emails, phone numbers, card-like numbers, SIN-format numbers, and the
  customer's name/company/email.
* Prompt-injection hardening: website content is wrapped in `<untrusted_data>` tags (fake closing tags
  are neutralised) and the system rules say it is data only. More importantly, **the AI cannot act**:
  its output must be one JSON object that passes a strict schema (types, enums, lengths, no extra
  fields). The Business Automation schema only allows `follow_up_task`; anything else is rejected and
  the rule-based result is used instead. Accepted output can only become text or a pending proposal.
* No key → `get_llm()` returns None and every agent uses deterministic rules, labelled
  **"Rule-based (no AI key set)"**. If the AI fails/returns bad output the label says
  "Rule-based (AI unavailable: …)". AI output is never faked.

### Threat Intelligence (`shieldflow/threat_intel.py`)

CISA Known Exploited Vulnerabilities JSON (free, no key), cached 24 h next to the database
(`kev_cache.json`; an older cache is used if a refresh fails). Software is detected from the
`Server`/`X-Powered-By` evidence (Apache, nginx, IIS, PHP, OpenSSL, Tomcat, ASP.NET, WordPress,
Drupal, Jetty, LiteSpeed, Express, Joomla) and matched by vendor/product name. KEV has **no version
ranges**, so a match means "this product has actively exploited bugs — check your version", never
"you are vulnerable". No software visible → "no matching needed". Feed down and no cache →
**"feed unavailable"**. `THREAT_INTEL_ENABLED=0` turns lookups off.

### Security Assistant (`shieldflow/agents/support.py`)

Loads only the signed-in customer's vulnerabilities, latest scores and threat matches (by user id;
admins also only see their own data here). A safety filter runs **before** any AI call and refuses
attacking others' sites, malware/phishing creation and credential theft, while allowing defensive
questions ("how do I stop someone stealing my passwords?"). Without a key it answers from built-in
FAQ topics (SPF, DKIM, DMARC, HSTS, CSP, TLS, cookies, clickjacking, phishing, ransomware,
passwords, KEV) and the customer's own data ("what should I fix first?", "what is my score?").
Limit: `CHAT_MESSAGES_PER_HOUR` (30).

## 3b. Plans, subscriptions, billing and payments (Phase 4)

### Plans and limits (`shieldflow/plans.py`)

| Plan | Price (CAD/month) | Websites | Automatic re-scans | Scans / 24 h | Email checks / month | Assistant messages / 24 h |
|------|------|------|------|------|------|------|
| Starter | $29 | 2 | off, weekly | 10 | 10 | 20 |
| Professional | $79 | 10 | off, daily, weekly | 40 | 60 | 100 |
| Business | $149 | 25 | off, daily, weekly | 100 | 200 | 300 |
| Enterprise | custom (admin sets price) | 100 | off, daily, weekly | 300 | 1000 | 1000 |

* The per-hour scan rate limit and per-site cool-down from Phase 1 still apply on top.
* Limits are checked in the core functions (add website, set schedule, scan, email check, assistant),
  so the dashboard, API and scheduler all enforce them. Admins acting on a customer's site are held to
  that customer's plan. Admins' own use is unlimited.
* Only **trialing** and **active** subscriptions can create new things. **past_due, paused, canceled**
  accounts are read-only (view + export still work). API answers **402** with a plain message.

### Subscription lifecycle (`shieldflow/billing.py`)

```
register ──► trialing (14 days, no card) ──checkout──► active ──period end──► renewed (new invoice)
                 │ trial ends, no payment                │ cancel → cancel_at_period_end ─► canceled at period end
                 ▼                                       │ downgrade → scheduled, applied at period end
              past_due ◄──── renewal payment fails ──────┘ upgrade → now, prorated invoice
              (read-only; pay the open invoice or check out again → active)       admin: pause / resume
```

* **Upgrade:** immediate; charge = (new price − old price) × share of the period left (simulated invoice).
  With Stripe, plan changes happen in the Stripe Customer Portal and Stripe computes proration.
* **Downgrade:** scheduled for the end of the paid period. No partial refunds.
* **Cancellation:** reason (list) + optional comment + confirmation tick; a retention offer is shown as
  text only. Active → ends at period end (resume possible until then). Trial → canceled now. Every step
  goes to `subscription_events` and the audit log.
* **Simulated subscriptions** are advanced by `run_lifecycle` (background checker every few minutes,
  or the admin button / `POST /api/admin/billing/run-lifecycle`). Stripe subscriptions are driven by
  Stripe (webhook or "Sync from Stripe").
* **Admin plan changes, refunds and account deletions** are approval records (`plan_change`,
  `refund_request`, `account_deletion`) that only an admin can approve. Approving a refund marks the
  invoice refunded; for Stripe invoices you issue the refund yourself in the Stripe Dashboard —
  ShieldFlow never moves money.

### Payments (`shieldflow/payments.py`)

| `STRIPE_SECRET_KEY` | Provider | Label shown |
|---|---|---|
| not set | Simulated | "Simulated payment (no Stripe key)" — every invoice says SIMULATED |
| `sk_test_...` | Stripe Checkout + Customer Portal + webhook + Sync | "Stripe TEST mode (no real money)" |
| `sk_live_...` | **Refused** unless `ALLOW_LIVE_PAYMENTS=true` (exact word) | "Billing disabled" + warning |

* Stripe is called with plain HTTPS requests (no SDK). Price ids come from `STRIPE_PRICE_STARTER`,
  `STRIPE_PRICE_PROFESSIONAL`, `STRIPE_PRICE_BUSINESS` (CAD monthly prices you create in Stripe).
* **Webhook** `POST /api/stripe/webhook`: Stripe-Signature HMAC-SHA256 check with
  `STRIPE_WEBHOOK_SECRET`, 5-minute replay window, event ids stored with a UNIQUE constraint →
  duplicates are ignored; if processing fails the event id is removed so Stripe's retry works.
  Handles checkout.session.completed, customer.subscription.*, invoice.paid / payment_succeeded /
  finalized / payment_failed.
* **Streamlit can't receive webhooks**, so the Billing page has **Sync from Stripe** (polls the
  checkout session, subscription and invoices). Same code path as the webhook.

### Tax (`shieldflow/tax.py`) and invoices

* `TAX_ENABLED=0` by default (no tax charged; label says so). When on: HST ON 13%, NS 14%, NB/NL/PE 15%;
  GST 5% elsewhere (PST/QST not calculated). Rates can be overridden with `TAX_RATES="ON=13,NS=14"`.
  Province comes from the customer's profile (default `TAX_DEFAULT_PROVINCE=ON`).
* Small-supplier note: you don't have to register for GST/HST until taxable sales pass $30,000 over
  four consecutive quarters; once registered, turn `TAX_ENABLED=1` on.
* Invoices: number `SF-YYYY-000001`, line items, subtotal, tax, total in CAD, status
  (open/paid/refunded/void/uncollectible), downloadable HTML with a SIMULATED / Stripe TEST banner.

### Revenue dashboard (`shieldflow/stats.py`)

* **MRR** = sum of monthly prices of *active* subscriptions (trials, past-due and paused don't count);
  **ARR** = MRR × 12.
* **Revenue this month** = paid invoices this month before tax (simulated invoices included so you can
  test — they are labelled). Tax collected is shown separately.
* **Churn** = paid subscriptions canceled this month ÷ (paid at month start + new paid this month).
* **Estimated profit** = revenue this month − expenses (the expenses table for the month, or the
  `MONTHLY_EXPENSES_CAD` setting if no rows). Plus revenue-by-month chart, plan mix, customer activity.
  The old "projected MRR" placeholder is gone.

### Accounts (`shieldflow/accounts.py`)

Profile (name, business, province), change password, JSON export of your own data (PIPEDA access),
deletion request → admin approval → websites/scans/risks/chats deleted, user anonymized
(`deleted-<id>@deleted.invalid`), invoices kept for tax records. Admin: customer list with plan, status
and usage; suspend/reactivate (logs out everywhere); one-time reset code shown on screen (no email);
plan change request → approval.

## 3c. Phase 5 — compliance, cloud, incidents, reports and automation

### Compliance readiness (`shieldflow/compliance.py`)
* Two frameworks, 20 controls each: SOC 2 (Trust Services Criteria references such as CC6.1, A1.2, C1.1)
  and ISO/IEC 27001:2022 (Clause 6.1 + Annex A references such as A.5.15, A.8.8). Titles are ShieldFlow's own
  plain-language summaries, not copies of the standards.
* Per customer and control: status `not_started / in_progress / implemented / not_applicable`, owner, evidence note.
* **Readiness % = (implemented + ½ × in progress) ÷ controls that apply.**
* **Automatic supporting evidence** (read-only, never marks a control implemented): latest passive scan per site
  (HTTPS/redirect, TLS cert + version, HSTS/CSP/clickjacking/nosniff), schedules and recent scans, overdue
  vulnerabilities, risk register, latest email grade, incidents, public storage checks, cloud questionnaire answers,
  ShieldFlow's own audit log.
* Disclaimer shown everywhere (page, CSV, PDF): self-assessment only — not a SOC 2 report, not an ISO certificate,
  not an audit.

### Cloud Security (`shieldflow/cloud.py`)
* 14-question posture questionnaire (identity/MFA, root account, access reviews, leavers, keys in code, public
  buckets, encryption, backups + restore tests, audit logging, alerts, exposed admin ports, patching, training).
  Weighted score (critical 3 / high 2 / medium 1), unanswered = "unsure", gaps sorted by severity with fixes.
  The provider field refuses anything that looks like a key/secret/password.
* **Public storage URL check:** HTTPS only; host must be AWS S3, Google Cloud Storage, Azure Blob, DigitalOcean
  Spaces or Cloudflare R2 (`*.r2.dev`); ownership checkbox required; one anonymous GET through `SafeFetcher`
  (DNS answers must be public, every redirect re-validated, timeouts, size cap). Results: `public_listing`
  (critical), `public_object`, `not_public`, `not_found`, `error`. A redirect to a non-storage host is not trusted.
  Limit per plan per 24 h (5 / 20 / 50 / 200). No guessing of names, no downloads, no writes.
* **Coming soon:** cloud account API connections. ShieldFlow never asks for or stores cloud keys.

### Incident Management (`shieldflow/incidents.py`)
* Incidents: title, description, severity (low→critical), status (open → investigating → contained → resolved →
  closed; closing requires resolved), assignee, website, playbook, source (`manual` / `suggested`).
* `incident_events` timeline: created, status, severity, assign, note — with actor and UTC time.
* Summary: active by severity, resolved, mean time to resolve.
* **Suggestions:** the Security Monitoring Agent proposes `open_incident` for each CRITICAL failed check in the
  HUMAN APPROVAL stage (deduplicated against open incidents and pending suggestions). Approving creates the
  incident; rejecting creates nothing.
* Playbooks (website security, data breach with PIPEDA steps, account compromise, ransomware, email spoofing,
  outage, lost device, other) are **guidance only** — no automated action exists.

### Reports & Analytics (`shieldflow/analytics.py`)
* Trends by month or ISO week: average scan score, scans, issues found/fixed, incidents opened/resolved, email
  score. Score history per website. Overview with 30-day score change. Admin: per-customer scores and history.
* CSV exports (score history, vulnerabilities, latest findings, incidents, trends, compliance checklists,
  customer scores for admins) with spreadsheet-formula neutralisation.
* PDF reports with **fpdf2** (pure Python): *Executive* (at-a-glance table, monthly score bar chart, top 5 actions,
  plain-language summary) and *Technical* (per-site scores, every open issue with fix, failing checks with
  evidence, email findings, cloud gaps and storage checks, incidents, compliance gaps). Core fonts → text is
  converted to Latin-1 safely. Stored in `generated_reports` for download and attachment.

### Scheduled reports, automation and the outbox (`agents/reporting.py`, `outbox.py`)
* `report_schedules`: weekly/monthly, executive/technical. Customers can only send to their own account email;
  admins choose the recipient. Plan limits: Starter 1 monthly; Professional 5, Business 10, Enterprise 25 (weekly or
  monthly). Past-due/paused/canceled accounts are skipped (retried next day).
* When due (background scheduler, `POST /api/admin/run-due-reports`, or "Run now"): a five-stage workflow run —
  Reporting Agent builds the PDF; Business Automation Agent proposes `deliver_report` (one pending at a time per
  schedule).
* `run_daily_automation`: once per 24 h prepares renewal / trial-ending reminder drafts (Phase 4 logic) for the admin.
* **Approval → outbox.** Approving `email_draft` or `deliver_report` calls `outbox.deliver_approved`:
  * default → row with status `simulated` ("NOT sent") — shown in Reports & Analytics → Outbox;
  * only if `EMAIL_SENDING_ENABLED=true` **and** `SMTP_HOST` + `SMTP_FROM` are set → one SMTP message with STARTTLS
    (PDF attached), daily cap `EMAIL_MAX_PER_DAY` (50); failures are recorded (`failed`), never retried automatically.
  * Recipient/subject are validated (no header injection); an invalid item returns to the approval queue.

## 4. Security design

* **Authorization first:** a website can't be added without the ownership / written-permission
  checkbox; text + UTC timestamp are stored and audit-logged. Optional proof: DNS TXT
  `_shieldflow-verify.<domain>` or `https://<domain>/.well-known/shieldflow-verify.txt`.
* **SSRF protection (`url_safety.py`):** http/https only; no `user:pass@`; ports 80/443 only;
  domain names only (raw IPs and tricks like `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`
  rejected); no localhost/.local/.internal/metadata names; **every resolved IPv4/IPv6 address must
  be public** (private, loopback, link-local, CGNAT, reserved, multicast, IPv4-mapped IPv6, 6to4,
  NAT64 blocked).
* **Scanner (`scanner.py`):** one GET per URL, max 5 redirects with **re-validation of every hop**,
  connection pinned to the validated IP (TLS still checks the real host name — stops DNS
  rebinding), 5 s connect / 10 s read timeouts, 1 MB download cap, honest User-Agent
  `ShieldFlowAI-SafeScanner`, proxies from environment ignored. No exploits, no brute force,
  no crawling, no forms.
* **Rate limits:** per customer N scans per window (default 5/hour) + per-site cool-down
  (default 300 s), stored in the DB. Login: 5 failures / 15 min per email → temporary lock.
* **Accounts:** bcrypt (cost 12) password hashes; roles `admin` / `customer`; every query for
  customer data filters by owner (tested). API sessions: random tokens, only an HMAC-SHA256 of
  the token is stored, 8 h expiry, logout revokes.
* **Audit log:** registration, login (success/failure/lockout), logout, website add/verify, scan
  start/complete/fail, approvals. Admin-only.
* **Output safety:** website-supplied text is HTML-escaped in the dashboard and report.
* **Phase 5:** no cloud credentials anywhere; storage checks reuse the SSRF-safe fetcher and an allow-list of
  storage hosts; owner scoping on every new table (admins may pick a customer); all new actions audit-logged
  (`compliance.*`, `cloud.*`, `incident.*`, `report.*`, `report_schedule.*`, `outbox.*`); markdown in user-supplied
  incident titles is neutralised in widget labels; data export and account deletion include the new tables.
* **Money safety (P4):** live Stripe keys refused by default; no code path issues refunds, payouts or
  transfers; refunds/plan changes/deletions need an admin approval; tests replace the HTTP layer and
  fail if anything tries to reach api.stripe.com.

## 5. Database (SQLite now, PostgreSQL later)

| Table | Purpose |
|-------|---------|
| users | email, bcrypt hash, role, name, company, timestamps |
| sessions | API token hashes, expiry, revoked flag |
| plans | starter 2900, professional 7900, business 14900 (CAD cents), enterprise NULL = custom |
| subscriptions | user → plan; (P4) status trialing/active/past_due/paused/canceled, period dates, cancel-at-period-end, scheduled downgrade, provider ids, custom Enterprise price |
| websites | url, hostname, attestation text + time, verification token/method/time |
| scans | status, score, risk level, final URL, HTTP status, response time, error |
| findings | check, severity, passed, explanation, recommendation, evidence, status |
| approvals | pending/approved/rejected, requesting agent, decider, note |
| agent_runs | stage-by-stage workflow record |
| reports | stored HTML report per scan |
| audit_log | who did what, when, from which IP |
| email_checks / email_findings | (P2) one row per email-security check + its findings |
| vulnerabilities / vuln_history | (P2) tracked issues per site+check, status, owner, due date, history |
| risks | (P2) risk register (likelihood, impact, treatment, status, source manual/suggested) |
| websites (+cols) | (P2) schedule, next_scan_at, email_domain, dkim_selectors · approvals (+payload) |
| workflow_runs / workflow_stages / agent_messages | (P3) run record, 5 stage records, persisted message bus |
| threat_matches | (P3) KEV matches per run/website |
| report_summaries | (P3) executive summary + its mode label per scan |
| llm_calls | (P3) AI call log for rate limits/caps (no prompt text) |
| chat_messages | (P3) Security Assistant history per customer, with mode label |
| approvals (+run_id), agent_runs (+run_id) | (P3) link to the workflow run |
| subscription_events | (P4) every subscription change: who, from/to status and plan, note |
| checkout_sessions | (P4) simulated or Stripe checkout sessions (open/completed) |
| invoices / invoice_lines | (P4) SF-YYYY-000001 numbers, CAD, subtotal, tax (rate + label + province), total, status, provider |
| webhook_events | (P4) Stripe event ids (unique → idempotent processing) |
| expenses | (P4) admin-entered monthly expenses (CAD) for profit |
| password_resets | (P4) one-time reset codes (sha256 hash only, 60 min expiry) |
| users (+cols) | (P4) province (for tax), deletion_requested_at |
| compliance_controls | (P5) per customer + framework + control: status, owner, evidence note |
| cloud_assessments | (P5) questionnaire answers (JSON), provider label, score |
| cloud_storage_checks | (P5) public storage URL checks: provider, attestation text, result, HTTP status |
| incidents / incident_events | (P5) incidents + timeline |
| generated_reports | (P5) stored PDF/CSV reports (manual or scheduled) |
| report_schedules | (P5) weekly/monthly report schedules, recipient, next run |
| outbox | (P5) approved emails: simulated / sent / failed, linked to the approval |

Existing Phase 1 databases are upgraded automatically on start (new columns added).

## 6. API (FastAPI, `/docs` for interactive docs)

| Method | Path | Who |
|--------|------|-----|
| GET | /health | public |
| GET | /api/modules, /api/plans | public |
| POST | /api/auth/register, /api/auth/login | public |
| POST | /api/auth/logout · GET /api/me | logged in |
| GET/POST | /api/websites | owner (admin sees all) |
| GET | /api/websites/{id}/verification · POST /api/websites/{id}/verify | owner |
| POST | /api/websites/{id}/scan | owner (rate limited → 429) |
| GET | /api/scans · /api/scans/{id} · /api/scans/{id}/report | owner |
| GET | /api/approvals · POST /api/approvals/{id}/decision | owner / admin |
| GET | /api/admin/stats · /api/admin/audit · /api/admin/customers | admin |
| DELETE | /api/websites/{id}?confirm=<hostname> | owner / admin (P2) |
| PUT | /api/websites/{id}/schedule | owner (P2) |
| POST | /api/websites/{id}/email-check · GET /api/email-checks · /api/email-checks/{id} | owner (P2) |
| GET/PATCH | /api/vulnerabilities · /api/vulnerabilities/{id} | owner / admin (P2) |
| GET/POST/PATCH | /api/risks · /api/risks/{id} · GET /api/risks/heatmap | owner / admin (P2) |
| POST | /api/admin/run-due-scans | admin (P2) |
| POST | /api/cron/run-due-scans (header X-Cron-Token) | only if CRON_TOKEN set (P2) |
| GET | /api/ai/status · /api/agents | logged in (P3) |
| GET | /api/agent-runs · /api/agent-runs/{id} (stages, messages, activity, approvals) | owner / admin (P3) |
| GET | /api/scans/{id}/summary · /api/tasks · /api/threat-intel | owner / admin (P3) |
| POST/GET | /api/assistant/chat (429 when limited) · /api/assistant/history | logged in, own data only (P3) |
| POST | /api/admin/threat-intel/refresh (503 = feed unavailable) | admin (P3) |
| POST | /api/admin/automation/reminder-drafts (P4: renewal / trial-ending drafts with price + tax; sends nothing) | admin (P3) |
| GET | /api/plans/limits · /api/billing/cancel-reasons | public (P4) |
| GET/PATCH | /api/me/profile · POST /api/me/password · GET /api/me/export · POST /api/me/delete-request | logged in (P4) |
| POST | /api/auth/reset-password (email + one-time code from an admin) | public (P4) |
| GET | /api/billing/subscription (plan, limits, usage, payment mode, history) | logged in (P4) |
| POST | /api/billing/checkout · /api/billing/checkout/{id}/simulate-pay (simulated mode only) | logged in (P4) |
| POST | /api/billing/portal · /api/billing/sync (Stripe test mode) | logged in (P4) |
| POST | /api/billing/change-plan · /api/billing/cancel · /api/billing/resume | logged in (P4) |
| GET/POST | /api/billing/invoices · /{id} · /{id}/html · /{id}/pay (simulated) · /{id}/refund-request | owner / admin (P4) |
| POST | /api/stripe/webhook (Stripe-Signature verified, idempotent; 503 if a live key is refused) | Stripe (P4) |
| POST | /api/admin/users/{id}/suspend · reactivate · reset-code · plan-change-request · pause · resume | admin (P4) |
| GET | /api/admin/revenue · /api/admin/activity | admin (P4) |
| GET/POST/DELETE | /api/admin/expenses | admin (P4) |
| POST | /api/admin/billing/run-lifecycle | admin (P4) |
| GET | /api/compliance/{soc2\|iso27001} · /export.csv · PUT /api/compliance/{fw}/{control_id} | owner; admin with `?owner_id=` (P5) |
| GET | /api/cloud/questions · GET/POST /api/cloud/assessment | owner; admin with `?owner_id=` (P5) |
| POST | /api/cloud/storage-check (needs `attested: true`) · GET /api/cloud/storage-checks | owner (P5) |
| GET/POST | /api/incidents · GET /api/incidents/playbooks · GET/PATCH /api/incidents/{id} | owner / admin (P5) |
| GET | /api/analytics/overview · /trends · /score-history | owner; admin with `?owner_id=` (P5) |
| GET | /api/admin/analytics/customers · /customers/{id}/history | admin (P5) |
| GET | /api/reports/export/{dataset}.csv · POST /api/reports/generate · GET /api/reports/generated · /{id}/download | owner / admin (P5) |
| GET/POST/PUT/DELETE | /api/report-schedules · /{id}/active · POST /{id}/run | owner / admin (P5) |
| GET | /api/outbox (mode + items) | owner / admin (P5) |
| POST | /api/admin/run-due-reports · /api/admin/run-daily-automation | admin (P5) |

Phase 5 errors: 400 for invalid input, 404 for someone else's data, 402 for plan limits.
Status codes added in Phase 4: **402** = plan limit reached or account read-only, **503** = billing refused
(live Stripe key without `ALLOW_LIVE_PAYMENTS=true`).

## 7. Scaling path

SQLite → PostgreSQL (Phase 6), a proper job queue/worker for schedules and agent runs when hosting is
paid, hosting on a Canadian region when revenue allows. The AI layer already swaps providers with one
setting (Phase 3). Billing (Phase 4) works in Stripe **test mode**; going live needs your explicit decision
(`ALLOW_LIVE_PAYMENTS=true`) plus the checklist in docs/ANDROID_SETUP.md.
