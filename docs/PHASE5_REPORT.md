# ShieldFlow AI — Phase 5 Report (v0.5.0, 5 Dec 2026)

The four remaining modules now work, plus reporting and business automation. **All 10 modules have a working
core.** The parts that are still not built are named "coming soon" inside each module.

## What was built

| Area | What works | Honest label |
|---|---|---|
| **Compliance (SOC 2 / ISO 27001)** | 20 SOC 2 + 20 ISO 27001 readiness controls. You can mark each one (not started / in progress / implemented / not applicable) and add an owner and an evidence note. Shows a readiness %. Supporting evidence is pulled automatically from scans (HTTPS, TLS, headers), schedules, overdue vulnerabilities, the risk register, the email grade, incidents, storage checks and cloud answers. CSV export. | "Self-assessment only – NOT a SOC 2 report, NOT an ISO 27001 certificate, NOT an audit" (on the page, CSV and PDF). Automatic evidence never marks a control implemented. |
| **Cloud Security** | A 14-question posture questionnaire with a weighted score and fixes sorted by severity. Optional **public storage URL check** for S3, GCS, Azure Blob, DO Spaces and R2: you must confirm you own the storage, then it sends one anonymous GET through the SSRF-safe fetcher, re-checking every redirect. Results: listable (critical), public object, not public, or not found. Plan limit per day. | No cloud keys are ever asked for or stored; the provider field refuses anything that looks like a secret. "Connect a cloud account (API): **Coming soon**". |
| **Incident Management** | Create, assign and track incidents: severity, 5 statuses (closing needs "resolved"), assignee, website, and a full timeline (status, severity, assignment, notes). Summary shows active incidents by severity and mean time to resolve. CSV export. **Critical scan finding → `open_incident` suggestion**, which waits for approval and is not repeated. 8 playbooks, including data breach with PIPEDA steps. | Playbooks are "guidance only – ShieldFlow takes no automatic action. Not legal advice." |
| **Reports & Analytics** | Trends by month or week: average score, scans, issues found/fixed, incidents, email score. Score history per site. 30-day score change. Admin view: per-customer scores and history. **Executive and Technical PDF** reports (fpdf2) and 8 CSV exports (spreadsheet formulas neutralised). Reports are stored and downloadable. | Every report says "passive checks, not a penetration test, audit or guarantee". |
| **Reporting + Business Automation agents** | **Weekly/monthly report schedules.** When a schedule is due, it runs through the 5-stage workflow: the Reporting Agent builds the PDF, then the Business Automation Agent proposes `deliver_report`, with only one pending per schedule. A daily run (once per 24 h) drafts renewal and trial-ending reminders. Approving an email draft or delivery puts it in the **outbox**. | Simulated by default: the outbox records it as "NOT sent". Real SMTP is used only if `EMAIL_SENDING_ENABLED=true` + `SMTP_HOST` + `SMTP_FROM` are set, and still only after approval. Daily cap; failures are recorded and never retried. |
| Plans | Public storage checks per day: 5 / 20 / 50 / 200. Report schedules: Starter 1 (monthly only), Professional 5, Business 10, Enterprise 25. Read-only statuses block new checks and schedules. | — |
| Privacy | JSON data export and account deletion now include all Phase 5 tables. | — |
| Version | v0.5.0 (sidebar, API). New requirement: `fpdf2` (pure Python). | — |

## Tests actually run (this box)

| Run | Result |
|---|---|
| `python -m pytest -q` — Python 3.13.5 (project venv) | **318 passed, 0 failed** (was 237; 81 new) |
| `python -m pytest -q` — fresh Python 3.12.16 venv from a clean copy | **318 passed, 0 failed** |
| API end-to-end, real uvicorn server, fresh DB (`notes/e2e5/run_api_e2e.sh`) | **128 passed, 0 failed** (Phases 1–4 regression + 45 Phase 5 checks) |
| UI end-to-end, real Streamlit + headless Google Chrome at Android phone size (412×900, touch, mobile UA) (`notes/e2e5/run_ui_e2e.sh`) | **66 passed, 0 failed**, no JavaScript errors |

New test files:
* `tests/test_phase5.py` (70 tests):
  * compliance readiness math and evidence mapping; owner isolation;
  * cloud scoring, the storage allow-list and SSRF blocking (including the 169.254.169.254 metadata IP), redirect-away, plan limits, no credentials sent;
  * the incident lifecycle and an approval-gated suggestion with no duplicates;
  * trends, CSV and PDF;
  * schedules, the outbox, real sending only when switched on (fake SMTP), failures and the daily cap;
  * reminder drafts reaching the outbox, header-injection refusal, daily automation once per 24 h;
  * export and deletion.
* `tests/test_phase5_api.py` (5): RBAC and status codes for every new endpoint.
* `tests/test_phase5_streamlit.py` (6): the new pages clicked through.

## Pass/fail per Phase 5 flow (E2E)

| Flow | UI (phone) | API |
|---|---|---|
| All 10 modules "Working", cloud API still "coming soon" | ✅ | ✅ |
| Compliance: disclaimer, evidence from the real example.com scan, mark a control, readiness %, CSV, isolation | ✅ | ✅ |
| Cloud: questionnaire + score + fixes; storage check needs attestation; non-storage / private-IP / http URLs refused | ✅ | ✅ |
| Incidents: create, update with timeline, close-before-resolve refused, playbook guidance, isolation, admin sees all | ✅ | ✅ |
| Reports: analytics metrics, Executive + Technical PDF download, CSV download, admin per-customer scores | ✅ | ✅ |
| Schedule → report built → delivery waits for approval → approve → **SIMULATED** in outbox | ✅ | ✅ |
| Run-now does not duplicate a pending delivery; pause schedule | — | ✅ |
| Daily automation (reminder drafts), once per 24 h | — | ✅ |
| Phase 5 actions in the audit log | — | ✅ |
| Full Phases 1–4 regression (register, billing, scan, email, vulns, risks, agents, cancel, refund, admin, deletion…) | ✅ | ✅ |

## Fixed during Phase 5

* **Report schedule form defaulted to "weekly"**, which Starter can't use, so creating a schedule failed (found by the Streamlit test). The form now offers only the frequencies the plan allows, monthly first.
* **Incident and compliance panels collapsed after "Update"/"Save"**, because the panel title (status) changed, which hid the new timeline (found by the phone E2E). Fixed: the edited item stays open.
* Score-history chart was empty with only one scan, and average scores showed as "54.0". Fixed: bar chart, a table, and a note.
* Agent permission name `send_report` broke the rule "no agent permission contains *send*". Renamed to `deliver_report`.
* An admin choosing a non-existent customer caused a database error. It now gives a clean "Customer not found".
* User text in incident titles could render Markdown links in panel titles. Now neutralised.

## Verified only with mocks / simulation

* **Real email sending:** tested with a fake SMTP server only (no SMTP account). In every E2E the outbox was simulated.
* **Public storage check against real buckets:** unit tests with a fake storage server only. We did not request any real bucket, because we own none, and checking someone else's storage would break the "only what you own" rule. Only the refusal paths ran against the real server.
* **Scheduled runs over weeks/months:** time-shifted in tests. The E2E triggered due schedules with the admin "run due" endpoint.

## Limitations

* Compliance has 20 + 20 controls (the most relevant for small businesses), not the full SOC 2 or ISO control sets. It is a readiness self-assessment, not an audit or certificate.
* Cloud: no cloud-account API connection yet (coming soon). Questionnaire answers are self-reported. The storage check only tells whether a URL is publicly listable.
* Incident playbooks are guidance; ShieldFlow never takes containment action.
* PDFs use built-in fonts: accents are kept, but emoji and some symbols are replaced. No logo or white-label branding yet.
* Schedules, reminders and the background checker run only while the app is awake.
* SQLite: Streamlit Community Cloud wipes data on restart (demo only).

## Next step

Phase 6:
* security testing (dependency audit, auth/RBAC and SSRF review, rate-limit review);
* PostgreSQL;
* production hosting checklist (Canadian region, backups, monitoring);
* legal pages;
* launch preparation and the 90-day plan.
