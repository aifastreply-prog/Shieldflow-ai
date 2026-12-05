# ShieldFlow AI — Phase 4 Report (v0.4.0, 5 Dec 2026)

Accounts, plans, subscriptions, invoices and payments (Stripe **test mode** or **simulated**), plus a full
end-to-end regression of every flow from Phases 1–4.

## What was built

| Area | What works |
|---|---|
| Plans | Starter CA$29, Professional CA$79, Business CA$149, Enterprise custom (admin sets price via approval). Limits enforced everywhere (see ARCHITECTURE §3b). |
| Trial | 14 days on sign-up, no card. Trial end → past due (read-only) until paid. |
| Subscriptions | trialing / active / past_due / paused / canceled; upgrade now with prorated invoice; downgrade at period end; cancel with reason + confirmation + retention text, at period end; resume; admin pause/resume. Every change in `subscription_events` + audit log. |
| Payments | No key → **"Simulated payment (no Stripe key)"**. `sk_test_`/`rk_test_` → Stripe Checkout, Customer Portal, **Sync from Stripe**, webhook. `sk_live_` → **refused** unless `ALLOW_LIVE_PAYMENTS=true` (red warning). |
| Webhook | `POST /api/stripe/webhook`: HMAC signature + 5-min replay window, idempotent by event id, retry-safe on errors. |
| Tax | `TAX_ENABLED=0` default; ON HST 13% default, NS 14%, NB/NL/PE 15%, GST 5% elsewhere, overrides via `TAX_RATES`; small-supplier ($30k) note. |
| Invoices | `SF-YYYY-000001`, line items, subtotal/tax/total in CAD, status, downloadable HTML with SIMULATED / TEST banner. |
| Revenue dashboard | Real MRR, ARR, active/trialing/past-due/paused/canceled counts, churn, new customers, revenue collected, tax collected, refunds, open invoices, expenses table (CAD), estimated profit, revenue-by-month chart, plan mix, customer activity. "Projected MRR" removed. |
| Accounts | Profile + province, change password, JSON export (PIPEDA), deletion request → admin approval (data deleted, user anonymized, invoices kept). |
| Admin | Customer list with plan/status/usage, suspend/reactivate, one-time reset code shown on screen (no email), plan change → approval, refund + deletion approvals (admin-only). |
| Reminders | Renewal / trial-ending email **drafts** with real date, price and tax — pending approval, never sent. |

## Tests actually run (this box)

| Run | Result |
|---|---|
| `python -m pytest -q` — Python 3.13 (project venv) | **237 passed, 0 failed** |
| `python -m pytest -q` — fresh Python 3.12.16 venv from a clean copy | **237 passed, 0 failed** |
| API end-to-end, real uvicorn server, fresh DB (`notes/e2e4/run_api_e2e.sh`) | **83 passed, 0 failed** |
| Live-key guard against a real server with a dummy `sk_live_` key | **3 passed, 0 failed** |
| UI end-to-end, real Streamlit + headless Google Chrome, Android phone size 412×900, touch, mobile UA (`notes/e2e4/run_ui_e2e.sh`) | **47 passed, 0 failed**, no JavaScript errors |

New test files: `tests/test_phase4_billing.py` (signature verification, live-key guard, plan limits, read-only
statuses, MRR/ARR/churn/profit math, cancellation + lifecycle, invoice tax math, webhook idempotency and retry,
mocked Stripe checkout/sync/portal/cancel, reset codes, suspend, admin plan change, refunds, export, deletion,
reminder drafts, API role isolation, 402 limits) and `tests/test_phase4_streamlit.py` (billing, account and
admin pages clicked through). In tests the HTTP layer to Stripe is replaced and any real call fails the test.

## Pass/fail checklist per flow (E2E)

| Flow | UI (phone) | API |
|---|---|---|
| Register (trial starts) | ✅ | ✅ |
| Login / wrong password / logout / refresh keeps session | ✅ | ✅ (token revoked on logout) |
| Plan selection + simulated checkout | ✅ | ✅ (double-pay blocked) |
| Invoices (CAD, HTML download) | ✅ | ✅ |
| Add website + attestation, private IP refused | ✅ | ✅ |
| Real passive scan of example.com + findings + report | ✅ | ✅ (13 findings) |
| Email check (SPF/DKIM/DMARC, real DNS) | ✅ | ✅ |
| Vulnerability lifecycle | ✅ | ✅ |
| Risk register + heat map | ✅ | ✅ |
| Scheduled scans (daily on Professional) | ✅ | ✅ |
| Threat intel (real CISA KEV feed) | ✅ | ✅ |
| Security Assistant (own data, refuses attacks) | ✅ | ✅ |
| AI agents run (5 stages) + approvals | ✅ | ✅ |
| Reports download | ✅ | ✅ |
| Upgrade (proration) / downgrade (scheduled) | ✅ | ✅ |
| Cancellation (reason, confirm, retention text, end of period, undo) | ✅ | ✅ |
| Refund request → admin approval (no money moved) | ✅ | ✅ |
| Renewal reminder drafts (never sent) | ✅ | ✅ |
| Admin: suspend/reactivate, reset code → new password, plan change via approval (Enterprise CA$499), pause/resume | ✅ | ✅ |
| Revenue dashboard (MRR/ARR/churn/expenses/profit/activity) | ✅ | ✅ |
| Stripe webhook endpoint (signature, duplicate, bad signature) | — | ✅ (locally signed) |
| Live-key guard | — (unit + Streamlit tests) | ✅ |
| Audit log | ✅ | ✅ |
| Data export (JSON) | ✅ | ✅ |
| Delete website | ✅ | ✅ |
| Account deletion → admin approval → can't log in | ✅ | ✅ |

## Verified only with mocks / simulation

* **Real Stripe** (Checkout, Customer Portal, Sync, refunds in the Stripe Dashboard): mocked Stripe API in
  tests only — we have no Stripe account or key, and never used real keys.
* **Webhooks from Stripe**: endpoint tested with events signed locally with a dummy secret, not sent by Stripe.
* **Payments in E2E**: the simulated provider. No real money in any run.
* **Real AI** (Gemini/Groq): rule-based mode only (no key); AI paths tested with simulated replies.
* **Email**: nothing is ever sent; reminders are drafts.
* **Lifecycle over time** (trial end, renewals, failed payment): time-shifted in tests; the E2E ran the
  lifecycle once with nothing due.

## Fixed during the regression

* Login tabs jumped back to "Log in" after logout, hiding the "Password changed" message on the reset tab
  (cookie-clearing element moved below the tabs).
* Invoice list used a non-existent column (crash on the Billing page) — caught by the new Streamlit test.
* Webhook returned 400 instead of 503 when a live key is refused.
* Limits table mixed numbers/text (Arrow warning).

## Box-specific note

This build box's DNS answers every name with a private address, which ShieldFlow correctly refuses. For
the example.com E2E, a test harness (outside the shipped code) validated the URL with public DNS-over-HTTPS
and routed through the sandbox — the same method as Phases 1–3. The shipped safety code was not changed.

## Limitations

* Payments are simulated until you add a Stripe **test** key; live payments need your explicit
  `ALLOW_LIVE_PAYMENTS=true`.
* Streamlit can't receive webhooks — use **Sync from Stripe**, or host the API publicly.
* Simulated renewals run only while the app is awake (or via "Run lifecycle now").
* Tax: HST/GST only, no PST/QST; refunds are records — you refund in Stripe yourself.
* SQLite; Streamlit Community Cloud wipes data on restart (demo only).
* Revenue includes simulated invoices (labelled) so you can test the dashboard.

## Next step

Phase 5: Compliance Automation, Cloud Security Monitoring, Incident Management, Security Reports & Analytics.
