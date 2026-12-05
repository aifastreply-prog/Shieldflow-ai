"""ShieldFlow AI - Streamlit dashboard (Phase 5).

Run:  streamlit run app.py
This single process is all you need on Replit. It uses the same tested core
code (the `shieldflow` package) as the FastAPI API in api/main.py.
"""
from __future__ import annotations

import re
import time
from html import escape

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

import json

from shieldflow import (APP_NAME, __version__, accounts, analytics, audit, auth, billing, cloud, compliance,
                        email_security, incidents, llm, outbox, payments, plans, risk, scheduler, services, stats, tax,
                        threat_intel, vulns, websites, workflow)
from shieldflow.agents.reporting import (ScheduleError, create_schedule,
                                         delete_schedule, list_schedules, run_now, set_active)
from shieldflow.outbox import OutboxError
from shieldflow.agents import CustomerSupportAgent
from shieldflow.agents.automation import draft_renewal_reminders
from shieldflow.config import get_settings
from shieldflow.modules import LIVE, MODULES
from shieldflow.ratelimit import RateLimitError

st.set_page_config(page_title=APP_NAME, page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.block-container {padding-top: 1.4rem; max-width: 1200px;}
.sf-hero {background: linear-gradient(135deg,#0b1f3a 0%,#1e40af 100%); color:#fff; padding:18px 22px;
          border-radius:14px; margin-bottom:14px;}
.sf-hero h2 {margin:0; color:#fff;} .sf-hero p {margin:4px 0 0 0; opacity:.85;}
.sf-card {background:#fff; border:1px solid #e5e7eb; border-radius:12px; padding:14px 16px;
          box-shadow:0 1px 2px rgba(0,0,0,.05); margin-bottom:10px;}
.sf-badge {display:inline-block; padding:2px 9px; border-radius:999px; font-size:12px; font-weight:600;}
.sf-live {background:#dcfce7; color:#166534;} .sf-soon {background:#f1f5f9; color:#475569;}
.sev {color:#fff; border-radius:6px; padding:1px 8px; font-size:12px; font-weight:700;}
.sev-critical{background:#7f1d1d}.sev-high{background:#dc2626}.sev-medium{background:#d97706}
.sev-low{background:#2563eb}.sev-info{background:#16a34a}
div[data-testid="stMetric"] {background:#fff; border:1px solid #e5e7eb; border-radius:12px; padding:10px 14px;}
</style>
""", unsafe_allow_html=True)



def _secrets_to_env() -> None:
    """Streamlit Community Cloud keeps secrets in st.secrets; copy simple values into
    environment variables so the shared config code can read them. Never overrides."""
    import os
    try:
        for key, value in st.secrets.items():
            if isinstance(value, (str, int, float)) and key.isupper() and key not in os.environ:
                os.environ[key] = str(value)
    except Exception:  # no secrets file - that's fine (Replit/Codespaces use env vars)
        pass


_secrets_to_env()
settings = get_settings()
conn = services.get_conn(settings)


@st.cache_resource
def _start_scheduler() -> bool:
    """Start the background scheduled-scan checker once per server process."""
    return scheduler.start_background(lambda: services.get_conn(settings), settings)


_start_scheduler()   # fresh connection per page run


def hero(title: str, subtitle: str = "") -> None:
    # escape() stops any user- or website-supplied text from injecting HTML
    st.markdown(f"<div class='sf-hero'><h2>{escape(title)}</h2><p>{escape(subtitle)}</p></div>",
                unsafe_allow_html=True)


def sev_badge(sev: str, passed: bool = False) -> str:
    label = "PASS" if passed else sev.upper()
    cls = "info" if passed else sev
    return f"<span class='sev sev-{cls}'>{label}</span>"


COOKIE = "sf_session"


def _cookie_script(value: str, max_age: int) -> None:
    """Set (or clear) the login cookie in the browser so a page refresh keeps you logged in.
    The cookie only holds a random session token; the server stores just its HMAC hash."""
    components.html(
        "<script>try{var w=window.parent;var sec=w.location.protocol==='https:'?'; Secure':'';"
        f"w.document.cookie='{COOKIE}={value}; Path=/; Max-Age={max_age}; SameSite=Strict'+sec;}}catch(e){{}}</script>",
        height=0)


def restore_from_cookie() -> dict | None:
    """After a refresh Streamlit forgets the session, so look for our login cookie."""
    try:
        token = st.context.cookies.get(COOKIE)
    except Exception:
        token = None
    if not isinstance(token, str) or not token:
        return None
    user = auth.user_from_token(conn, token, settings.secret_key)   # checks expiry + revocation
    if user:
        st.session_state["auth"] = {"user_id": user["id"], "login_time": time.time(), "token": token}
    return user


def current_user() -> dict | None:
    """Logged-in user, re-read from the DB; logs out after SESSION_HOURS."""
    data = st.session_state.get("auth")
    if not data and not st.session_state.get("logged_out"):
        restore_from_cookie()
        data = st.session_state.get("auth")
    if not data:
        return None
    if data.get("token") and not auth.user_from_token(conn, data["token"], settings.secret_key):
        st.session_state.pop("auth", None)   # session revoked (logout elsewhere / password change)
        return None
    if time.time() - data["login_time"] > settings.session_hours * 3600:
        st.session_state.pop("auth", None)
        st.warning("Your session expired. Please log in again.")
        return None
    user = auth.get_user(conn, data["user_id"])
    if not user or not user["is_active"]:
        st.session_state.pop("auth", None)
        return None
    return user


# ---------------------------------------------------------------- login page
def login_page() -> None:
    clear_cookie = st.session_state.pop("clear_cookie", False)
    hero(f"🛡️ {APP_NAME}", "Simple, safe website security monitoring for Canadian small businesses.")
    if services.bootstrap_error:
        st.warning(services.bootstrap_error + " Set them in Replit Secrets (see docs/ANDROID_SETUP.md), then restart.")
    tab_login, tab_register, tab_reset = st.tabs(["Log in", "Create account", "Reset password with a code"])
    with tab_login:
        with st.form("login"):
            email = st.text_input("Email")
            password = st.text_input("Password", type="password")
            if st.form_submit_button("Log in", type="primary"):
                try:
                    user = auth.authenticate(conn, email, password)
                    token = auth.create_session(conn, user, settings.secret_key, settings.session_hours)
                    st.session_state["auth"] = {"user_id": user["id"], "login_time": time.time(), "token": token}
                    st.session_state["set_cookie"] = token
                    st.session_state.pop("logged_out", None)
                    st.rerun()
                except auth.AuthError as exc:
                    st.error(str(exc))
    with tab_register:
        plan_rows = conn.execute("SELECT * FROM plans WHERE price_cad_cents IS NOT NULL ORDER BY price_cad_cents").fetchall()
        labels = {p["code"]: f"{p['name']} - {stats.cad(p['price_cad_cents'])}/month" for p in plan_rows}
        with st.form("register"):
            full_name = st.text_input("Your name")
            company = st.text_input("Business name (optional)")
            email = st.text_input("Email ")
            password = st.text_input("Password (10+ characters, letters and numbers)", type="password")
            plan = st.selectbox("Plan", list(labels), format_func=labels.get)
            st.caption(f"Starts a {plans.TRIAL_DAYS}-day free trial - no card needed. Pay later on the "
                       "'Billing & Plan' page. Enterprise is a custom quote: contact us after you sign up.")
            agree = st.checkbox("I agree to use ShieldFlow AI only on websites I own or have written permission to test.")
            if st.form_submit_button("Create account", type="primary"):
                if not agree:
                    st.error("Please accept the acceptable-use rule.")
                else:
                    try:
                        auth.create_user(conn, email, password, full_name=full_name, company=company, plan_code=plan)
                        st.success("Account created. You can now log in.")
                    except auth.AuthError as exc:
                        st.error(str(exc))
    with tab_reset:
        st.caption("Forgot your password? ShieldFlow does not send email. Ask the administrator for a one-time "
                   f"reset code (valid {accounts.RESET_MINUTES} minutes) and enter it here.")
        with st.form("reset", clear_on_submit=True):
            r_email = st.text_input("Email  ")
            r_code = st.text_input("One-time reset code")
            r_new = st.text_input("New password (10+ characters, letters and numbers) ", type="password")
            if st.form_submit_button("Set new password", type="primary"):
                try:
                    accounts.reset_password_with_code(conn, r_email, r_code, r_new)
                    st.success("Password changed. You can now log in.")
                except (accounts.AccountError, auth.AuthError, RateLimitError) as exc:
                    st.error(str(exc))
    if clear_cookie:
        # rendered AFTER the tabs so the tabs keep their place (otherwise they reset to "Log in" on the next run)
        _cookie_script("", 0)


# ---------------------------------------------------------------- pages
def page_business(user: dict) -> None:
    hero("Business Dashboard", "Real numbers from subscriptions and invoices. All amounts in Canadian dollars (CAD).")
    pm = payments.mode()
    st.caption(f"Payments: **{pm['label']}**. Trials are not revenue. Revenue = paid invoices (excluding tax).")
    if pm["warning"]:
        st.error(pm["warning"])
    s = stats.business_stats(conn, user, settings.monthly_expenses_cad_cents)
    c = st.columns(4)
    c[0].metric("Monthly recurring revenue (MRR)", stats.cad(s["mrr_cents"]),
                help="Sum of monthly prices of ACTIVE paid subscriptions (excludes trials, past-due, paused).")
    c[1].metric("Annual run-rate (ARR)", stats.cad(s["arr_cents"]), help="MRR x 12.")
    c[2].metric("Revenue collected this month", stats.cad(s["revenue_this_month_cents"]),
                f"tax collected {stats.cad(s['tax_collected_this_month_cents'])}", delta_color="off",
                help="Paid invoices this month, before tax. Simulated invoices count here so you can test - "
                     "they are labelled SIMULATED and no real money moved.")
    c[3].metric("Estimated profit this month", stats.cad(s["estimated_profit_cents"]),
                f"expenses {stats.cad(s['monthly_expenses_cents'])}", delta_color="off",
                help=f"Revenue collected this month minus expenses ({s['expenses_source']}).")
    c = st.columns(4)
    c[0].metric("Customers", s["total_customers"], f"+{s['new_customers_this_month']} this month", delta_color="off")
    c[1].metric("Active paid subscriptions", s["active_subscriptions"],
                f"{s['canceling_at_period_end']} canceling at period end", delta_color="off")
    c[2].metric("Trialing / past due / paused", f"{s['trialing_subscriptions']} / {s['past_due_subscriptions']} / "
                f"{s['paused_subscriptions']}")
    c[3].metric("Churn this month", f"{s['churn_rate_pct']}%", f"{s['churned_this_month']} canceled", delta_color="off",
                help="Paid subscriptions canceled this month / paid subscriptions at the start of the month.")
    c = st.columns(4)
    c[0].metric("Revenue all time", stats.cad(s["revenue_all_time_cents"]),
                f"refunded {stats.cad(s['refunded_cents'])}", delta_color="off")
    c[1].metric("Open (unpaid) invoices", s["open_invoices"])
    c[2].metric("Security alerts (critical/high)", s["security_alerts"])
    c[3].metric("Pending approvals", s["pending_approvals"])
    c = st.columns(4)
    c[0].metric("Websites monitored", s["websites"], f"{s['verified_websites']} verified", delta_color="off")
    c[1].metric("Scans run", s["scans"], f"{s['failed_scans']} failed", delta_color="off")
    c[2].metric("Open vulnerability records", s["open_issues"])
    c[3].metric("Customer reports", s["reports"])
    c = st.columns(4)
    c[0].metric("Active vulnerabilities", s["vulns_active"], f"{s['vulns_overdue']} overdue", delta_color="inverse")
    c[1].metric("Fixes verified by re-scan", s["vulns_verified"])
    c[2].metric("Open risks (high+critical)", f"{s['risks_open']} ({s['risks_high_critical']})")
    c[3].metric("Email checks (grade D/F)", f"{s['email_checks']} ({s['email_domains_failing']})")
    rev = pd.DataFrame(s["revenue_by_month"])
    st.subheader("Revenue collected by month (CAD, before tax)")
    if not rev.empty and rev["revenue_cents"].sum() > 0:
        rev["CAD"] = rev["revenue_cents"] / 100
        st.bar_chart(rev.set_index("month")[["CAD"]])
    else:
        st.caption("No paid invoices yet. Revenue appears here when a customer pays (simulated or Stripe test).")
    left, right = st.columns(2)
    with left:
        st.subheader("Plan mix")
        mix = pd.DataFrame(s["plan_mix"])
        if not mix.empty:
            mix["price"] = mix["price_cad_cents"].apply(lambda v: stats.cad(None if pd.isna(v) else int(v)))
            cols = [c for c in ("plan", "price", "active", "trialing") if c in mix.columns]
            st.dataframe(mix[cols], hide_index=True, width="stretch")
            if "active" in mix.columns and mix["active"].sum() > 0:
                st.bar_chart(mix.set_index("plan")[["active"]])
    with right:
        st.subheader("Monthly expenses (CAD)")
        month = s["month"]
        exp = stats.list_expenses(conn, user, month)
        if exp:
            st.dataframe(pd.DataFrame(exp)[["id", "month", "category", "description", "amount_cents"]]
                         .assign(amount=lambda d: d["amount_cents"].apply(stats.cad)).drop(columns="amount_cents"),
                         hide_index=True, width="stretch")
        else:
            st.caption(f"No expenses entered for {month}. Using MONTHLY_EXPENSES_CAD "
                       f"({stats.cad(settings.monthly_expenses_cad_cents)}) until you add some.")
        with st.form("expense", clear_on_submit=True):
            e_month = st.text_input("Month (YYYY-MM)", value=month)
            e_cat = st.selectbox("Category", ["Hosting", "Domain", "AI API", "Software", "Stripe fees", "Marketing",
                                              "Accounting", "Other"])
            e_desc = st.text_input("Description (optional)")
            e_amt = st.number_input("Amount (CA$)", min_value=0.0, step=1.0, format="%.2f")
            if st.form_submit_button("Add expense"):
                try:
                    stats.add_expense(conn, user, e_month, e_cat, int(round(e_amt * 100)), e_desc)
                    st.rerun()
                except stats.ExpenseError as exc:
                    st.error(str(exc))
        if exp:
            del_id = st.selectbox("Delete expense #", [e["id"] for e in exp], key="del_exp")
            if st.button("🗑️ Delete expense"):
                stats.delete_expense(conn, user, del_id)
                st.rerun()
    st.subheader("Customer activity")
    act = stats.customer_activity(conn, user, 50)
    if act:
        st.dataframe(pd.DataFrame(act), hide_index=True, width="stretch")
    else:
        st.caption("No customer activity yet.")
    with st.expander(f"⏱️ Scheduled scans: {s['scheduled_sites']} site(s) on a schedule"):
        st.caption("A background checker runs every few minutes while the app is awake. Free hosts "
                   "(Codespaces, Replit, Streamlit Cloud) sleep when idle - nothing runs while asleep. "
                   "Press the button after waking the app to catch up.")
        st.write(f"Last automatic check: {scheduler.last_run.get('at') or 'not yet'} (UTC)")
        if st.button("▶️ Run due scans now"):
            audit.log(conn, "schedule.manual_trigger", user=user)
            with st.spinner("Running due scans..."):
                results = scheduler.run_due_scans(conn, settings)
            st.write(results or "Nothing was due.")
    with st.expander("🔁 Subscription lifecycle (simulated subscriptions)"):
        st.caption("Advances SIMULATED subscriptions: trial end -> past due, period end -> renewal (simulated invoice), "
                   "scheduled downgrade or cancellation. Stripe subscriptions are updated by Stripe "
                   "(webhook or 'Sync from Stripe'). No real money moves.")
        if st.button("▶️ Run lifecycle now"):
            out = billing.run_lifecycle(conn)
            audit.log(conn, "billing.lifecycle_run", user=user, details={"changes": len(out)})
            st.write(out or "Nothing was due.")
    st.subheader("AI agent activity")
    runs = workflow.list_agent_runs(conn, user, 10)
    if runs:
        st.dataframe(pd.DataFrame(runs)[["created_at", "agent", "stage", "status", "summary"]],
                     hide_index=True, width="stretch")
    else:
        st.caption("No agent activity yet - run a scan.")
    st.subheader("Website monitoring status")
    show_status_table(user)


def show_status_table(user: dict) -> None:
    data = stats.website_status(conn, user)
    if not data:
        st.caption("No websites yet.")
        return
    df = pd.DataFrame(data)
    cols = ["hostname", "verified", "last_scan_at", "score", "risk_level", "http_status", "response_ms"]
    if user["role"] == "admin":
        cols.insert(1, "owner_email")
    df["verified"] = df["verified"].map({1: "✅", 0: "—"})
    st.dataframe(df[cols], hide_index=True, width="stretch")


def page_overview(user: dict) -> None:
    hero(f"Welcome, {user.get('full_name') or user['email']}", "Your website security at a glance.")
    sites = websites.list_websites(conn, user)
    open_f = workflow.list_open_findings(conn, user)
    pending = workflow.list_approvals(conn, user, "pending")
    c = st.columns(4)
    c[0].metric("Websites", len(sites))
    c[1].metric("Open issues", len(open_f))
    c[2].metric("High / critical", sum(1 for f in open_f if f["severity"] in ("high", "critical")))
    c[3].metric("Waiting for your approval", len(pending))
    st.subheader("Website status")
    show_status_table(user)
    if not sites:
        st.info("Start by adding your website in **My Websites**.")


def page_websites(user: dict) -> None:
    hero("My Websites", "Add a website you own (or have written permission to test).")
    with st.form("add_site", clear_on_submit=True):
        url = st.text_input("Website address", placeholder="https://www.yourbusiness.ca")
        attest = st.checkbox(websites.ATTESTATION_TEXT)
        if st.form_submit_button("Add website", type="primary"):
            try:
                site = websites.add_website(conn, user, url, attest)
                st.success(f"Added {site['hostname']}. Your confirmation was recorded at {site['attested_at']} (UTC).")
            except websites.WebsiteError as exc:
                st.error(str(exc))
    for site in websites.list_websites(conn, user):
        with st.expander(f"{'✅' if site['verified'] else '🔸'} {site['hostname']}  —  {site['url']}"):
            if user["role"] == "admin":
                st.write(f"Owner: {site.get('owner_email')}")
            st.write(f"Permission confirmed: {site['attested_at']} (UTC)")
            opts = list(websites.SCHEDULES)
            new_sched = st.selectbox("Automatic re-scan", opts, index=opts.index(site.get("schedule") or "off"),
                                     key=f"sched{site['id']}",
                                     help="Runs while the app is awake. Same rate limits as manual scans.")
            if new_sched != (site.get("schedule") or "off"):
                websites.set_schedule(conn, user, site["id"], new_sched)
                st.success(f"Schedule set to {new_sched}.")
                st.rerun()
            if site.get("next_scan_at"):
                st.caption(f"Next automatic scan due: {site['next_scan_at']} (UTC)")
            if site["verified"]:
                st.success(f"Domain ownership verified by {site['verified_method']} on {site['verified_at']} (UTC).")
            else:
                st.markdown("**Optional: prove you own this domain** (recommended before publishing reports).")
                value = websites.expected_value(site)
                st.markdown(f"**Option A - DNS TXT record** at your domain provider:\n\n"
                            f"- Name/Host: `_shieldflow-verify` (full name `_shieldflow-verify.{site['hostname']}`)\n"
                            f"- Value: `{value}`")
                st.markdown(f"**Option B - file** at `https://{site['hostname']}{websites.WELL_KNOWN_PATH}` "
                            f"containing `{value}`")
                b1, b2 = st.columns(2)
                for col, method in ((b1, "dns"), (b2, "file")):
                    if col.button(f"Check {method.upper()}", key=f"v{method}{site['id']}"):
                        if websites.verify_website(conn, user, site["id"], method):
                            st.success("Verified!")
                            st.rerun()
                        else:
                            st.warning("Not verified yet. DNS changes can take up to an hour.")
            with st.popover("🗑️ Delete this website"):
                st.warning("This permanently deletes the website and all its scans, findings, reports, email "
                           "checks and vulnerability records. Risks in your register are kept. This cannot be undone.")
                typed = st.text_input(f"Type {site['hostname']} to confirm", key=f"del{site['id']}")
                if st.button("Delete permanently", key=f"delbtn{site['id']}", type="primary"):
                    try:
                        websites.delete_website(conn, user, site["id"], typed)
                        st.success("Deleted.")
                        st.rerun()
                    except websites.WebsiteError as exc:
                        st.error(str(exc))


def page_scan(user: dict) -> None:
    hero("Website Security Monitoring", "Passive checks only: one page, no attacks, no password guessing.")
    sites = websites.list_websites(conn, user)
    if not sites:
        st.info("Add a website first in **My Websites**.")
        return
    choice = st.selectbox("Website", sites, format_func=lambda s: f"{s['hostname']} ({s['url']})")
    st.caption(f"Limits: {settings.scans_per_window} scans per {settings.scan_window_minutes} min per customer, "
               f"and {settings.site_cooldown_seconds} s between scans of the same site.")
    if st.button("🔍 Run safe scan", type="primary"):
        with st.spinner("Checking HTTPS, certificate, headers and cookies..."):
            try:
                scan = workflow.run_scan(conn, user, choice["id"], settings)
                st.session_state["last_scan"] = scan["id"]
                if scan["status"] == "failed":
                    st.error(f"Scan failed: {scan['error']}")
            except (RateLimitError, websites.WebsiteError) as exc:
                st.warning(str(exc))
    scans = workflow.list_scans(conn, user, website_id=choice["id"])
    if not scans:
        return
    ids = [s["id"] for s in scans]
    default = ids.index(st.session_state["last_scan"]) if st.session_state.get("last_scan") in ids else 0
    scan_id = st.selectbox("Scan", ids, index=default,
                           format_func=lambda i: next(f"#{s['id']} - {s['started_at']} - {s['status']}" for s in scans if s["id"] == i))
    show_scan(user, scan_id)


def show_scan(user: dict, scan_id: int) -> None:
    scan = workflow.get_scan(conn, user, scan_id)
    findings = workflow.list_findings(conn, user, scan_id)
    issues = [f for f in findings if not f["passed"]]
    c = st.columns(4)
    c[0].metric("Security score", f"{scan['score']}/100" if scan["score"] is not None else "-")
    c[1].metric("Risk level", scan["risk_level"] or "-")
    c[2].metric("Issues", len(issues))
    c[3].metric("Checks passed", len(findings) - len(issues))
    if scan.get("error"):
        st.error(scan["error"])
    try:
        html = workflow.get_report(conn, user, scan_id)
        st.download_button("⬇️ Download report (HTML)", html, file_name=f"shieldflow-report-scan-{scan_id}.html",
                           mime="text/html")
    except workflow.WorkflowError:
        pass
    for f in findings:
        # Everything that came from the scanned website is escaped before display.
        e = {k: escape(str(f[k] or "")) for k in ("title", "explanation", "recommendation", "evidence", "status")}
        st.markdown(
            f"<div class='sf-card'>{sev_badge(f['severity'], bool(f['passed']))} <b>{e['title']}</b>"
            f"<br><small>{e['explanation']}</small>"
            + ("" if f["passed"] else f"<br><small><b>Fix:</b> {e['recommendation']}</small>")
            + (f"<br><small style='color:#64748b'>Evidence: {e['evidence']}</small>" if f["evidence"] else "")
            + (f"<br><small>Status: {e['status']}</small>" if not f["passed"] else "")
            + "</div>", unsafe_allow_html=True)


def page_approvals(user: dict) -> None:
    hero("Pending Approvals", "Human approval is required before any fix or external action. Nothing is automatic.")
    st.caption("Approving records your decision and marks the fix plan as approved. ShieldFlow "
               "never changes your website itself - you or your web developer apply the fix. "
               "Approving a risk suggestion adds it to your Risk Register; an incident suggestion opens an incident. "
               "Approved emails go to the outbox: " + outbox.mode_label() + ".")
    pending = workflow.list_approvals(conn, user, "pending")
    if not pending:
        st.success("Nothing waiting for approval.")
    for a in pending:
        with st.container(border=True):
            st.text(f"#{a['id']} · {a['hostname'] or '-'} · {a['action_type']} · requested by {a['requested_by_agent']} · {a['created_at']} (UTC)")
            if user["role"] == "admin":
                st.caption(f"Customer: {a['owner_email']}")
            st.text(a["description"])
            payload = json.loads(a.get("payload") or "{}")
            if a["action_type"] in ("email_draft", "deliver_report"):
                st.caption(("Scheduled report delivery (PDF attached). " if a["action_type"] == "deliver_report" else
                            "Email DRAFT. ") + "Approving places it in the outbox - " + outbox.mode_label() + ".")
                st.code(f"To: {payload.get('to')}\nSubject: {payload.get('subject')}\n\n{payload.get('body')}",
                        language=None)
            elif a["action_type"] == "open_incident":
                st.caption("Approving opens an incident (status 'open') with a guidance playbook. No other action is "
                           "taken. Rejecting just dismisses the suggestion.")
            elif a["action_type"] == "follow_up_task" and payload.get("detail"):
                st.text(payload["detail"])
                st.caption(payload.get("mode", ""))
            elif a["action_type"] in ("plan_change", "refund_request", "account_deletion"):
                st.caption({"plan_change": "Approving applies the plan change to the customer's subscription.",
                            "refund_request": "Approving records the refund. Simulated invoices are marked refunded; "
                                              "for Stripe invoices you issue the refund yourself in the Stripe Dashboard.",
                            "account_deletion": "Approving deletes the customer's security data and anonymizes the "
                                                "account. Invoices are kept for tax records. This can't be undone."}
                           [a["action_type"]] + ("" if user["role"] == "admin" else " Only an admin can decide this."))
            elif a["action_type"] == "enable_schedule":
                st.caption("Approving turns on automatic passive re-scans for this website (you can turn it off any time).")
            note = st.text_input("Note (optional)", key=f"note{a['id']}")
            b1, b2 = st.columns(2)
            for col, decision, label in ((b1, "approved", "✅ Approve"), (b2, "rejected", "✖️ Reject / accept risk")):
                if col.button(label, key=f"{decision}{a['id']}"):
                    try:
                        workflow.decide_approval(conn, user, a["id"], decision, note)
                        st.rerun()
                    except (workflow.WorkflowError, PermissionError, billing.BillingError,
                            accounts.AccountError) as exc:
                        st.error(str(exc))
    done = workflow.list_approvals(conn, user, None)
    done = [a for a in done if a["status"] != "pending"]
    if done:
        st.subheader("Decided")
        st.dataframe(pd.DataFrame(done)[["id", "hostname", "status", "decided_at", "decision_note", "description"]],
                     hide_index=True, width="stretch")


def ai_badge() -> str:
    return llm.mode_label(llm.get_llm())


def page_agents(user: dict) -> None:
    hero("AI Agents", "DATA COLLECTION → ANALYSIS → RISK DECISION → HUMAN APPROVAL → REPORT")
    client = llm.get_llm()
    if client:
        st.success(f"AI mode: **{client.label}**. AI can only write text and *propose* items; "
                   "every proposal waits for your approval.")
    else:
        st.info("AI mode: **Rule-based (no AI key set)**. All agents use built-in rules. "
                "Add a free Gemini or Groq key (see ANDROID_SETUP.md) to turn on AI text.")
    st.subheader("The seven agents")
    status_icon = {"done": "🟢", "waiting": "🟡", "failed": "🔴", "idle": "⚪", "ready": "🟢"}
    agents_ = workflow.agents_status(conn, user)
    cols = st.columns(2)
    for i, a in enumerate(agents_):
        with cols[i % 2].container(border=True):
            st.markdown(f"**{status_icon.get(a['status'], '⚪')} {a['name']}** · `{a['status']}`")
            st.caption(a["role"])
            st.text(f"Last: {a['last_activity'] or '-'} (UTC)\n{a['last_summary'] or ''}")
            with st.expander("Inputs, outputs and permitted actions"):
                st.write("**Inputs:** " + "; ".join(a["inputs"]))
                st.write("**Outputs:** " + "; ".join(a["outputs"]))
                st.write("**Permitted actions:** " + ", ".join(f"`{x}`" for x in a["permitted_actions"]))
                st.caption("None of these is destructive. Actions starting with propose: only create a pending approval.")

    pending = workflow.list_approvals(conn, user, "pending")
    st.subheader(f"Pending approvals ({len(pending)})")
    if pending:
        st.dataframe(pd.DataFrame(pending)[["id", "hostname", "action_type", "requested_by_agent", "description"]],
                     hide_index=True, width="stretch")
        st.caption("Decide them on the ✅ Approvals page.")
    else:
        st.caption("Nothing waiting.")

    st.subheader("Workflow runs")
    runs = workflow.list_runs(conn, user, 30)
    if not runs:
        st.caption("No runs yet. Run a scan to start one.")
        return
    labels = {f"Run #{r['id']} · {r['hostname'] or r['trigger']} · {r['status']} · {r['started_at']} (UTC)": r["id"]
              for r in runs}
    pick = st.selectbox("Choose a run to see its stage timeline", list(labels))
    run = workflow.get_run(conn, user, labels[pick])
    st.caption(f"Trigger: {run['trigger']} · Mode: {run['ai_mode']} · Pending approvals: "
               f"{sum(1 for a in run['approvals'] if a['status'] == 'pending')}")
    for stg in run["stages"]:
        icon = {"done": "✅", "running": "⏳", "failed": "❌"}.get(stg["status"], "•")
        with st.container(border=True):
            st.markdown(f"{icon} **{stg['seq']}. {stg['stage']}** · {escape(stg['agents'] or '')}")
            st.text(stg["summary"] or "")
    if run.get("error"):
        st.error(f"Run failed: {run['error']}")
    with st.expander(f"Agent messages on the bus ({len(run['messages'])})"):
        if run["messages"]:
            st.dataframe(pd.DataFrame(run["messages"])[["stage", "from_agent", "to_agent", "kind", "payload"]],
                         hide_index=True, width="stretch")
    with st.expander("Agent activity log"):
        acts = workflow.list_agent_runs(conn, user, 200)
        if acts:
            st.dataframe(pd.DataFrame(acts)[["created_at", "run_id", "agent", "stage", "status", "summary"]],
                         hide_index=True, width="stretch")


def page_assistant(user: dict) -> None:
    hero("Security Assistant", "Ask about your own findings. It only sees your data.")
    client = llm.get_llm()
    st.caption(f"Mode: **{llm.mode_label(client)}**. Safety policy: no help attacking sites you don't own, "
               "no malware, no credential theft. Not a substitute for a professional security assessment.")
    bot = CustomerSupportAgent(conn, client)
    for m in bot.history(user, 40):
        with st.chat_message("user" if m["role"] == "user" else "assistant"):
            st.text(m["content"])
            if m["role"] == "assistant" and m["mode"]:
                st.caption(m["mode"])
    q = st.chat_input("e.g. What should I fix first?")
    if q:
        try:
            bot.ask(user, q)
        except (llm.LLMRateLimited, ValueError) as exc:
            st.warning(str(exc))
            return
        st.rerun()


def page_threats(user: dict) -> None:
    hero("Threat Intelligence", "Free CISA Known Exploited Vulnerabilities (KEV) catalog, matched to your server software.")
    fs = threat_intel.feed_status()
    if fs.get("cached"):
        st.write(f"Feed: CISA KEV · catalog {fs['catalog_version']} · {fs['count']} entries · "
                 f"downloaded {fs['age_hours']} h ago ({fs['status']}).")
    else:
        st.write(f"Feed: {fs['status']}. It downloads automatically during the next scan that shows a software name.")
    if not workflow.threat_intel_enabled():
        st.warning("Threat feed lookups are turned off (THREAT_INTEL_ENABLED=0).")
    st.caption("How matching works: if your site's headers reveal software (e.g. 'Server: Apache/2.4'), we list "
               "known-exploited CVEs for that product. The catalog has no version ranges, so a match does NOT "
               "prove your site is vulnerable - check you run a patched version. If no software is visible, "
               "there is nothing to match (that's good).")
    if user["role"] == "admin" and st.button("🔄 Refresh feed now"):
        try:
            threat_intel.refresh()
            audit.log(conn, "threat_intel.refresh", user=user)
            st.success("Feed refreshed.")
        except threat_intel.FeedUnavailable:
            st.error("feed unavailable")
    matches = workflow.list_threat_matches(conn, user)
    if matches:
        st.dataframe(pd.DataFrame(matches)[["hostname", "software", "cve_id", "vendor", "product", "name",
                                            "date_added", "ransomware"]], hide_index=True, width="stretch")
    else:
        st.success("No known-exploited matches for your websites' latest scans.")


def page_tasks(user: dict) -> None:
    hero("Tasks & Drafts", "Approved follow-up tasks and email drafts. Nothing is sent without approval.")
    items = workflow.list_tasks(conn, user)
    if user["role"] == "admin":
        if st.button("✉️ Draft renewal / trial-ending reminders (pending approval)"):
            out = draft_renewal_reminders(conn, user)
            st.success(f"{out['drafts']} draft(s) created in run #{out['run_id']}. Review them on the Approvals page. "
                       "Nothing is sent without approval (" + outbox.mode_label() + ").")
    if not items:
        st.caption("No approved tasks or drafts yet.")
    for a in items:
        payload = json.loads(a["payload"] or "{}")
        with st.container(border=True):
            st.text(f"#{a['id']} · {a['action_type']} · {a['hostname'] or '-'} · approved {a['decided_at']} (UTC)")
            st.text(a["description"])
            if a["action_type"] == "email_draft":
                st.caption("Approved. See 📈 Reports & Analytics → Outbox for its delivery status ("
                           + outbox.mode_label() + "). You can also copy it and send it yourself.")
                st.code(f"To: {payload.get('to')}\nSubject: {payload.get('subject')}\n\n{payload.get('body')}",
                        language=None)
            elif payload.get("detail"):
                st.text(payload["detail"])


def page_customers(user: dict) -> None:
    hero("Customers", "Manage customer accounts. Plan changes go through an approval record.")
    data = accounts.list_customers(conn, user)
    if not data:
        st.caption("No customers yet.")
        return
    df = pd.DataFrame(data)
    df["price"] = df["monthly_price_cents"].apply(stats.cad)
    cols = ["id", "email", "full_name", "company", "province", "is_active", "plan", "subscription_status", "price",
            "period_end", "cancel_at_period_end", "used_websites", "created_at", "last_login_at"]
    st.dataframe(df[[c for c in cols if c in df.columns]], hide_index=True, width="stretch")
    labels = {c["id"]: f"#{c['id']} {c['email']}" for c in data}
    cid = st.selectbox("Customer", list(labels), format_func=labels.get)
    cust = next(c for c in data if c["id"] == cid)
    st.write(f"**{cust['email']}** · plan `{cust['plan']}` · status `{cust['subscription_status']}` · "
             f"account {'active' if cust['is_active'] else 'SUSPENDED'}")
    t1, t2, t3, t4 = st.tabs(["Account", "Password reset", "Plan change", "Subscription"])
    with t1:
        reason = st.text_input("Reason (kept in the audit log)", key="susp_reason")
        if cust["is_active"]:
            if st.button("⛔ Suspend account"):
                accounts.set_active(conn, user, cid, False, reason)
                st.rerun()
        elif st.button("✅ Reactivate account"):
            accounts.set_active(conn, user, cid, True, reason)
            st.rerun()
        st.caption("Suspending logs the customer out everywhere and blocks login. Their data is kept.")
    with t2:
        st.caption(f"ShieldFlow sends no email. Generate a one-time code (valid {accounts.RESET_MINUTES} minutes), "
                   "give it to the customer yourself (phone, in person), and they enter it on the login page.")
        if st.button("🔑 Generate one-time reset code"):
            st.session_state["reset_code"] = (cid, accounts.create_reset_code(conn, user, cid))
        rc = st.session_state.get("reset_code")
        if rc and rc[0] == cid:
            st.warning("Shown once. Copy it now.")
            st.code(rc[1], language=None)
    with t3:
        plan_codes = list(plans.LIMITS)
        new_plan = st.selectbox("New plan", plan_codes, key="adm_plan")
        price = None
        if new_plan == "enterprise":
            price = st.number_input("Agreed Enterprise price (CA$/month)", min_value=0.0, step=10.0, format="%.2f")
        why = st.text_input("Reason (required)", key="adm_plan_reason")
        if st.button("Request plan change (needs approval)"):
            try:
                aid = accounts.request_plan_change(conn, user, cid, new_plan, why,
                                                   int(round(price * 100)) if price else None)
                st.success(f"Approval #{aid} created. Approve it on the Approvals page to apply it.")
            except accounts.AccountError as exc:
                st.error(str(exc))
    with t4:
        note = st.text_input("Note", key="sub_note")
        b1, b2 = st.columns(2)
        if b1.button("⏸️ Pause subscription"):
            billing.set_status(conn, user, cid, "paused", note)
            st.rerun()
        if b2.button("▶️ Resume (active)"):
            billing.set_status(conn, user, cid, "active", note)
            st.rerun()
        st.caption("Pause/resume only changes ShieldFlow's record. For Stripe subscriptions, also pause in the "
                   "Stripe Dashboard. Paused accounts are read-only.")
        hist = billing.history(conn, auth.get_user(conn, cid))
        if hist:
            st.dataframe(pd.DataFrame(hist), hide_index=True, width="stretch")


def page_audit(user: dict) -> None:
    hero("Audit Log", "Every login, registration, website, scan and approval is recorded.")
    entries = audit.list_entries(conn, user, 500)
    if entries:
        st.dataframe(pd.DataFrame(entries), hide_index=True, width="stretch")


def page_account(user: dict) -> None:
    hero("My Account", "Your profile, password, data export and account deletion.")
    with st.form("profile"):
        st.subheader("Profile")
        full_name = st.text_input("Name", value=user.get("full_name") or "")
        company = st.text_input("Business name", value=user.get("company") or "")
        provs = list(tax.PROVINCES)
        prov = st.selectbox("Province / territory (used for sales tax on invoices)", provs,
                            index=provs.index(user.get("province") or "ON"),
                            format_func=lambda k: f"{k} - {tax.PROVINCES[k][0]}")
        if st.form_submit_button("Save profile"):
            try:
                accounts.update_profile(conn, user, full_name=full_name, company=company, province=prov)
                st.success("Profile saved.")
            except accounts.AccountError as exc:
                st.error(str(exc))
    with st.form("pw", clear_on_submit=True):
        st.subheader("Change password")
        cur = st.text_input("Current password", type="password")
        new = st.text_input("New password (10+ characters, letters and numbers)", type="password")
        new2 = st.text_input("Repeat new password", type="password")
        if st.form_submit_button("Change password", type="primary"):
            if new != new2:
                st.error("The new passwords do not match.")
            else:
                try:
                    auth.change_password(conn, user, cur, new)
                    st.success("Password changed. Tip: also update ADMIN_PASSWORD in your Secrets.")
                except auth.AuthError as exc:
                    st.error(str(exc))
    st.subheader("Download my data (JSON)")
    st.caption("Under PIPEDA you can get a copy of the personal information we hold about you.")
    if st.button("Prepare my data export"):
        audit.log(conn, "account.export", user=user)
        st.session_state["export_json"] = json.dumps(accounts.export_data(conn, user), indent=2, default=str)
    if st.session_state.get("export_json"):
        st.download_button("⬇️ Download shieldflow-my-data.json", st.session_state["export_json"],
                           file_name="shieldflow-my-data.json", mime="application/json")
    if user["role"] != "admin":
        st.subheader("Delete my account")
        st.caption("Sends a deletion request to the administrator for approval. When approved, your websites, scans, "
                   "risks and chats are deleted and your profile is anonymized. Invoices are kept (tax records). "
                   "Export your data first.")
        with st.form("delete_req", clear_on_submit=True):
            confirm = st.text_input("Type your email address to confirm")
            if st.form_submit_button("Request account deletion"):
                try:
                    aid = accounts.request_deletion(conn, user, confirm)
                    st.success(f"Deletion request #{aid} sent for approval.")
                except accounts.AccountError as exc:
                    st.error(str(exc))


def page_billing(user: dict) -> None:
    hero("Billing & Plan", "Your plan, limits, invoices and cancellation. All prices in CAD.")
    pm = payments.mode()
    if pm["provider"] == "simulated":
        st.info(f"🧪 **{pm['label']}** - checkout and invoices are simulated. No card, no real money.")
    elif pm["ok"]:
        st.info(f"💳 Payments: **{pm['label']}**")
    if pm["warning"]:
        st.error(pm["warning"])
    if user["role"] == "admin":
        st.caption("Admins are not billed. Manage customers on the Customers page.")
        return
    qp = st.query_params.get("checkout")
    if qp == "success" and pm["provider"] == "stripe":
        st.success("Back from Stripe checkout. Press 'Sync from Stripe' to update your plan "
                   "(Streamlit can't receive Stripe webhooks).")
    sub = billing.get_subscription(conn, user)
    if not sub:
        st.warning("No subscription yet. Choose a plan below.")
    else:
        lim = plans.LIMITS[sub["plan_code"]]
        use = plans.usage(conn, user)
        c = st.columns(4)
        c[0].metric("Plan", sub["plan_name"], stats.cad(billing.monthly_price(sub)) + "/month", delta_color="off")
        c[1].metric("Status", sub["status"].replace("_", " "))
        until = sub.get("current_period_end") if sub["status"] != "trialing" else sub.get("trial_end")
        c[2].metric("Trial ends" if sub["status"] == "trialing" else "Current period ends", (until or "-")[:10])
        c[3].metric("Payment", {"simulated": "Simulated", "stripe": "Stripe"}.get(sub["provider"], sub["provider"]))
        if sub["cancel_at_period_end"]:
            st.warning(f"Your subscription ends on {(sub['current_period_end'] or '')[:10]}.")
        if sub.get("scheduled_plan_code"):
            st.info(f"Downgrade to {sub['scheduled_plan_code']} scheduled for {(sub['current_period_end'] or '')[:10]}.")
        if sub["status"] in ("past_due", "paused", "canceled"):
            st.error("Your account is read-only (no new websites, scans, email checks or assistant messages) until "
                     "a payment is made or the subscription is reactivated. You can still view and export your data.")
        st.dataframe(pd.DataFrame([
            {"limit": "Websites", "used": use["websites"], "allowed": lim["websites"]},
            {"limit": "Scans (last 24h)", "used": use["scans_per_day"], "allowed": lim["scans_per_day"]},
            {"limit": "Email checks (this month)", "used": use["email_checks_per_month"],
             "allowed": lim["email_checks_per_month"]},
            {"limit": "Assistant messages (last 24h)", "used": use["assistant_per_day"],
             "allowed": lim["assistant_per_day"]},
            {"limit": "Automatic re-scans", "used": "-", "allowed": ", ".join(lim["schedules"])},
        ]).astype(str), hide_index=True, width="stretch")

    st.subheader("Choose or change plan")
    plan_rows = conn.execute("SELECT * FROM plans ORDER BY price_cad_cents IS NULL, price_cad_cents").fetchall()
    labels = {p["code"]: f"{p['name']} - " + (f"{stats.cad(p['price_cad_cents'])}/month" if p["price_cad_cents"]
                                              else "custom quote (contact us)") for p in plan_rows}
    chosen = st.selectbox("Plan", [c for c in labels if c != "enterprise"], format_func=labels.get,
                          index=0 if not sub or sub["plan_code"] == "enterprise"
                          else list(billing.SELF_SERVICE_PLANS).index(sub["plan_code"]))
    st.caption("Enterprise: custom pricing set by an admin - contact us. Upgrades take effect now with a prorated "
               "charge for the rest of the period; downgrades take effect at the end of the paid period (no partial "
               "refunds). " + tax.SMALL_SUPPLIER_NOTE)
    needs_checkout = not sub or sub["status"] in ("trialing", "past_due", "canceled")
    if needs_checkout and pm["ok"]:
        price = billing.plan_price(conn, chosen)
        t = tax.compute(price, user.get("province") or "ON")
        st.write(f"Pay **{stats.cad(t['total_cents'])}** now for 1 month of {labels[chosen].split(' - ')[0]} "
                 f"({t['label']}).")
        if pm["provider"] == "simulated":
            confirm = st.checkbox("I understand this is a SIMULATED payment - no card is charged.", key="simconfirm")
            if st.button("💳 Pay with simulated checkout", type="primary"):
                if not confirm:
                    st.error("Tick the box first.")
                else:
                    prov = payments.get_provider()
                    cs = prov.checkout(conn, user, chosen)
                    prov.complete(conn, user, cs["session_id"])
                    st.success("Payment simulated. Your subscription is active and an invoice was created.")
                    st.rerun()
        else:
            if st.button("Create Stripe checkout link (test mode)", type="primary"):
                try:
                    cs = payments.get_provider().checkout(conn, user, chosen)
                    st.session_state["checkout_url"] = cs["url"]
                except payments.PaymentError as exc:
                    st.error(str(exc))
            if st.session_state.get("checkout_url"):
                st.link_button("➡️ Open Stripe checkout", st.session_state["checkout_url"])
                st.caption("Test card: 4242 4242 4242 4242, any future date, any CVC. Then come back and press Sync.")
    elif sub and sub["status"] in ("active",) and pm["ok"]:
        if st.button("Change to this plan"):
            try:
                out = billing.change_plan(conn, user, chosen)
                st.success(out["note"])
            except billing.BillingError as exc:
                st.error(str(exc))
    if pm["provider"] == "stripe" and pm["ok"]:
        b1, b2 = st.columns(2)
        if b1.button("🔄 Sync from Stripe"):
            try:
                st.success(payments.get_provider().sync(conn, user))
            except payments.PaymentError as exc:
                st.error(str(exc))
        if b2.button("Manage billing (Stripe)"):
            try:
                st.session_state["portal_url"] = payments.get_provider().portal(conn, user)
            except payments.PaymentError as exc:
                st.error(str(exc))
        if st.session_state.get("portal_url"):
            st.link_button("➡️ Open Stripe customer portal", st.session_state["portal_url"])

    if sub and sub["status"] in ("active", "trialing") and not sub["cancel_at_period_end"]:
        with st.expander("Cancel subscription"):
            st.info(billing.RETENTION_OFFER)
            with st.form("cancel"):
                reason = st.selectbox("Why are you leaving?", billing.CANCEL_REASONS)
                comment = st.text_area("Anything else? (optional)")
                ok = st.checkbox("Yes, cancel my subscription" + (" at the end of the paid period"
                                                                 if sub["status"] == "active" else " now"))
                if st.form_submit_button("Confirm cancellation"):
                    try:
                        prov = payments.get_provider() if sub["provider"] == "stripe" else None
                        out = billing.cancel(conn, user, reason, comment, confirm=ok, provider=prov)
                        st.success(out["message"])
                    except (billing.BillingError, payments.PaymentError) as exc:
                        st.error(str(exc))
    elif sub and sub["cancel_at_period_end"] and sub["status"] == "active":
        if st.button("↩️ Keep my subscription (undo cancellation)"):
            try:
                prov = payments.get_provider() if sub["provider"] == "stripe" else None
                billing.resume(conn, user, provider=prov)
                st.rerun()
            except (billing.BillingError, payments.PaymentError) as exc:
                st.error(str(exc))

    st.subheader("Invoices")
    invs = billing.list_invoices(conn, user)
    if not invs:
        st.caption("No invoices yet.")
    for inv in invs:
        with st.container(border=True):
            st.text(f"{inv['number']} · {inv['status']} · {stats.cad(inv['total_cents'])} "
                    f"(tax {stats.cad(inv['tax_cents'])}) · {inv['issued_at'][:10]} · {inv['provider']}")
            full = billing.get_invoice(conn, user, inv["id"])
            b1, b2, b3 = st.columns(3)
            b1.download_button("⬇️ HTML", billing.render_invoice_html(full), file_name=f"{inv['number']}.html",
                               mime="text/html", key=f"dl{inv['id']}")
            if inv["status"] == "open" and inv["provider"] == "simulated":
                if b2.button("Pay (simulated)", key=f"pay{inv['id']}"):
                    billing.pay_open_invoice(conn, user, inv["id"])
                    st.rerun()
            if inv["status"] == "paid":
                why = b3.text_input("Refund reason", key=f"rr{inv['id']}")
                if b3.button("Request refund", key=f"rf{inv['id']}"):
                    try:
                        aid = billing.request_refund(conn, user, inv["id"], why or "No reason given")
                        st.success(f"Refund request #{aid} sent for admin approval. No money moves automatically.")
                    except billing.BillingError as exc:
                        st.error(str(exc))


SEV_ICON = {"critical": "🟥", "high": "🔴", "medium": "🟠", "low": "🔵", "info": "🟢"}


def page_email(user: dict) -> None:
    hero("Email Security (SPF · DKIM · DMARC)",
         "Reads public DNS records only. Nothing is sent to your mail server.")
    sites = websites.list_websites(conn, user)
    if not sites:
        st.info("Add a website first in **My Websites** - you can check the email domain of a website you registered.")
        return
    site = st.selectbox("Website", sites, format_func=lambda s: s["hostname"], key="email_site")
    options = email_security.allowed_domains(site)
    default = options.index(site["email_domain"]) if site.get("email_domain") in options else len(options) - 1
    domain = st.radio("Email domain to check", options, index=default, horizontal=True)
    selectors = st.text_input("Your DKIM selector(s) (optional, comma-separated)",
                              value=site.get("dkim_selectors") or "",
                              help="Find it in an email you sent: header DKIM-Signature ... s=SELECTOR")
    st.caption(f"We also try {len(email_security.COMMON_DKIM_SELECTORS)} common selectors "
               "(google, selector1, selector2, default, k1 ...).")
    if st.button("📧 Check email security", type="primary"):
        try:
            with st.spinner("Reading DNS records..."):
                chk = email_security.run_email_check(conn, user, site["id"], domain, selectors)
            if chk["status"] == "failed":
                st.error(f"Check failed: {chk['error']}")
        except (email_security.EmailCheckError, websites.WebsiteError, RateLimitError) as exc:
            st.warning(str(exc))
    checks = email_security.list_checks(conn, user, site["id"])
    if not checks:
        return
    chk, findings = email_security.get_check(conn, user, checks[0]["id"])
    c = st.columns(4)
    c[0].metric("Grade", chk["grade"] or "-")
    c[1].metric("Score", f"{chk['score']}/100" if chk["score"] is not None else "-")
    c[2].metric("Issues", sum(1 for f in findings if not f["passed"]))
    c[3].metric("Checked (UTC)", (chk["checked_at"] or "")[:16].replace("T", " "))
    st.text(f"SPF:   {chk['spf_record'] or '(none)'}\nDMARC: {chk['dmarc_record'] or '(none)'}\n"
            f"DKIM selectors with a key: {chk['dkim_selectors'] or '(none found)'}\nMX: {chk['mx_hosts'] or '(none)'}")
    for f in findings:
        e = {k: escape(str(f[k] or "")) for k in ("title", "explanation", "recommendation", "evidence")}
        st.markdown(
            f"<div class='sf-card'>{sev_badge(f['severity'], bool(f['passed']))} <b>{e['title']}</b>"
            f"<br><small>{e['explanation']}</small>"
            + ("" if f["passed"] else f"<br><small><b>Fix:</b> {e['recommendation']}</small>")
            + (f"<br><small style='color:#64748b'>Evidence: {e['evidence']}</small>" if f["evidence"] else "")
            + "</div>", unsafe_allow_html=True)


def page_vulns(user: dict) -> None:
    hero("Vulnerability Management", "Every issue tracked until a re-scan verifies the fix.")
    summ = vulns.summary(conn, user)
    c = st.columns(5)
    c[0].metric("Open", summ["by_status"]["open"])
    c[1].metric("In progress", summ["by_status"]["in_progress"])
    c[2].metric("Overdue", summ["overdue"])
    c[3].metric("Fixed (awaiting re-scan)", summ["by_status"]["fixed"])
    c[4].metric("Verified", summ["by_status"]["verified"])
    status_filter = st.selectbox("Show", ["active", "all"] + vulns.STATUSES)
    items = vulns.list_vulns(conn, user)
    if status_filter == "active":
        items = [v for v in items if v["status"] in ("open", "in_progress", "fixed")]
    elif status_filter != "all":
        items = [v for v in items if v["status"] == status_filter]
    if not items:
        st.info("No vulnerability records here. Run a website scan or an email check.")
        return
    df = pd.DataFrame(items)
    df["sev"] = df["severity"].map(lambda x: f"{SEV_ICON.get(x, '')} {x}")
    df["overdue"] = df["overdue"].map({1: "⚠️ overdue", 0: ""})
    cols = ["id", "hostname", "source", "title", "sev", "status", "owner", "due_date", "overdue"]
    if user["role"] == "admin":
        cols.insert(1, "customer_email")
    st.dataframe(df[cols], hide_index=True, width="stretch")
    st.subheader("Update a record")
    vid = st.selectbox("Vulnerability", [v["id"] for v in items],
                       format_func=lambda i: next(f"#{v['id']} {v['hostname']} - {v['title']} ({v['status']})"
                                                  for v in items if v["id"] == i))
    v, history = vulns.get_vuln(conn, user, vid)
    st.caption(f"How to fix: {v['recommendation'] or '-'}")
    with st.form(f"vuln{vid}"):
        cur = v["status"] if v["status"] in vulns.MANUAL_STATUSES else "fixed"
        status = st.selectbox("Status", vulns.MANUAL_STATUSES, index=vulns.MANUAL_STATUSES.index(cur),
                              help="'verified' is set automatically when a re-scan no longer finds the issue.")
        owner = st.text_input("Owner (who fixes it)", value=v["owner"] or "")
        due = st.text_input("Due date (YYYY-MM-DD)", value=v["due_date"] or "")
        note = st.text_input("Note (optional)")
        if st.form_submit_button("Save", type="primary"):
            try:
                vulns.update_vuln(conn, user, vid, status=status if status != v["status"] else None,
                                  owner=owner, due_date=due or None, note=note)
                st.success("Saved.")
                st.rerun()
            except vulns.VulnError as exc:
                st.error(str(exc))
    st.markdown("**History**")
    st.dataframe(pd.DataFrame(history)[["ts", "actor", "from_status", "to_status", "note"]],
                 hide_index=True, width="stretch")


def heat_map_html(grid: list[list[int]]) -> str:
    def color(score):
        return "#7f1d1d" if score >= 20 else "#dc2626" if score >= 10 else "#f59e0b" if score >= 5 else "#16a34a"
    html = ["<table style='border-collapse:collapse;text-align:center;font-size:13px'>",
            "<tr><td></td>" + "".join(f"<td style='padding:4px'><b>L{l}</b></td>" for l in range(1, 6)) + "</tr>"]
    for impact in range(5, 0, -1):
        html.append(f"<tr><td style='padding:4px'><b>I{impact}</b></td>")
        for lk in range(1, 6):
            n = grid[impact - 1][lk - 1]
            html.append(f"<td style='width:48px;height:40px;background:{color(lk * impact)};color:#fff;"
                        f"border:2px solid #fff;font-weight:700'>{n or ''}</td>")
        html.append("</tr>")
    html.append("</table><small>L = likelihood (1 rare - 5 almost certain), I = impact (1 minor - 5 severe). "
                "Numbers = open risks.</small>")
    return "".join(html)


def page_risks(user: dict) -> None:
    hero("Risk Register", "Score = likelihood × impact (1-25). Suggested risks need your approval first.")
    summ = risk.summary(conn, user)
    c = st.columns(5)
    c[0].metric("Open risks", summ["open"])
    for i, lv in enumerate(("Critical", "High", "Medium", "Low")):
        c[i + 1].metric(lv, summ["by_level"][lv])
    pending = [a for a in workflow.list_approvals(conn, user, "pending") if a["action_type"] == "add_risk"]
    if pending:
        st.info(f"🧾 {len(pending)} suggested risk(s) are waiting in **✅ Approvals**. They are not in the register "
                "until someone approves them.")
    left, right = st.columns([1, 1])
    with left:
        st.markdown("**Heat map**")
        st.markdown(heat_map_html(risk.heat_map(conn, user)), unsafe_allow_html=True)
    with right:
        with st.form("new_risk", clear_on_submit=True):
            st.markdown("**Add a risk**")
            title = st.text_input("Title", placeholder="e.g. Staff laptop lost with customer files")
            desc = st.text_area("Description", height=70)
            cat = st.selectbox("Category", risk.CATEGORIES)
            lk = st.slider("Likelihood", 1, 5, 3)
            im = st.slider("Impact", 1, 5, 3)
            treat = st.selectbox("Treatment", risk.TREATMENTS)
            owner = st.text_input("Owner")
            if st.form_submit_button("Add risk", type="primary"):
                try:
                    r = risk.create_risk(conn, user, title, likelihood=lk, impact=im, description=desc,
                                         category=cat, treatment=treat, owner=owner)
                    st.success(f"Added (score {r['score']}, {r['level']}).")
                    st.rerun()
                except risk.RiskError as exc:
                    st.error(str(exc))
    items = risk.list_risks(conn, user)
    if not items:
        st.caption("No risks yet.")
        return
    df = pd.DataFrame(items)
    cols = ["id", "title", "category", "likelihood", "impact", "score", "level", "treatment", "status", "owner", "source"]
    if user["role"] == "admin":
        cols.insert(1, "customer_email")
    st.dataframe(df[cols], hide_index=True, width="stretch")
    st.subheader("Update a risk")
    rid = st.selectbox("Risk", [r["id"] for r in items],
                       format_func=lambda i: next(f"#{r['id']} {r['title']} ({r['score']})" for r in items if r["id"] == i))
    r = risk.get_risk(conn, user, rid)
    with st.form(f"risk{rid}"):
        a, b = st.columns(2)
        lk = a.slider("Likelihood", 1, 5, r["likelihood"], key=f"rl{rid}")
        im = b.slider("Impact", 1, 5, r["impact"], key=f"ri{rid}")
        status = a.selectbox("Status", risk.STATUSES, index=risk.STATUSES.index(r["status"]))
        treat = b.selectbox("Treatment", risk.TREATMENTS, index=risk.TREATMENTS.index(r["treatment"]))
        owner = st.text_input("Owner", value=r["owner"] or "")
        if st.form_submit_button("Save risk", type="primary"):
            risk.update_risk(conn, user, rid, likelihood=lk, impact=im, status=status, treatment=treat, owner=owner)
            st.success("Saved.")
            st.rerun()


# ================================================================ Phase 5 pages
P5_ERRORS = (compliance.ComplianceError, cloud.CloudError, incidents.IncidentError, analytics.ReportError,
             ScheduleError, OutboxError)


def owner_picker(user: dict, key: str, label: str = "Customer") -> int:
    """Customers always work on their own data. Admins choose a customer (or their own admin data)."""
    if user["role"] != "admin":
        return user["id"]
    custs = conn.execute("SELECT id, email FROM users WHERE role='customer' AND is_active=1 ORDER BY email").fetchall()
    opts = [user["id"]] + [c["id"] for c in custs]
    names = {user["id"]: f"Me (admin) - {user['email']}", **{c["id"]: c["email"] for c in custs}}
    return st.selectbox(label, opts, format_func=lambda i: names[i], key=key)


def md_safe(text: str) -> str:
    """User text inside widget labels (which render Markdown): neutralise links, images and formatting."""
    return re.sub(r"([\\`*_{}\[\]()#+!<>|~$])", r"\\\1", str(text or ""))


STATUS_ICON = {"implemented": "✅", "in_progress": "🟡", "not_started": "⬜", "not_applicable": "➖"}
EV_ICON = {"pass": "🟢", "partial": "🟡", "fail": "🔴", "none": "⚪"}


def page_compliance(user: dict) -> None:
    hero("Compliance Readiness (SOC 2 / ISO 27001)", "Self-assessment checklist with evidence notes and a readiness %.")
    st.warning("⚠️ " + compliance.DISCLAIMER)
    owner = owner_picker(user, "comp_owner")
    fw = st.radio("Framework", list(compliance.FRAMEWORKS), horizontal=True, key="comp_fw",
                  format_func=lambda k: {"soc2": "SOC 2", "iso27001": "ISO 27001"}[k])
    data = compliance.checklist(conn, user, fw, owner)
    c = st.columns(4)
    c[0].metric("Readiness", f"{data['readiness_pct']}%")
    c[1].metric("Implemented", f"{data['implemented']}/{data['applicable']}")
    c[2].metric("In progress", data["in_progress"])
    c[3].metric("Controls", data["total"])
    st.progress(data["readiness_pct"] / 100)
    st.caption(f"{data['name']}. Readiness = (implemented + half of in-progress) / controls that apply. Automatic evidence "
               "comes from your ShieldFlow data and never marks a control implemented by itself.")
    st.download_button("⬇️ Download checklist (CSV)", compliance.export_csv(conn, user, fw, owner),
                       file_name=f"shieldflow-{fw}-readiness.csv", mime="text/csv", key="comp_csv")
    for item in data["controls"]:
        with st.expander(f"{STATUS_ICON[item['status']]} {item['reference']} · {item['title']}",
                         expanded=st.session_state.get("ctl_open") == f"{fw}:{item['control_id']}"):
            st.write(f"**What good looks like:** {item['what_good_looks_like']}")
            for e in item["auto_evidence"]:
                st.write(f"{EV_ICON[e['status']]} {e['label']}: {e['detail']}")
            st.caption(item["auto_hint"])
            with st.form(f"ctl_{fw}_{item['control_id']}"):
                stv = st.selectbox("Status", compliance.STATUSES, index=compliance.STATUSES.index(item["status"]),
                                   format_func=lambda s: compliance.STATUS_LABEL[s])
                own = st.text_input("Owner (who is responsible)", value=item["owner"])
                note = st.text_area("Evidence note (what proves it, where it is kept)", value=item["evidence_note"])
                if st.form_submit_button("Save"):
                    try:
                        compliance.update_control(conn, user, fw, item["control_id"], status=stv, evidence_note=note,
                                                  owner=own, owner_id=owner)
                        st.session_state["ctl_open"] = f"{fw}:{item['control_id']}"   # keep it open after the rerun
                        st.success("Saved.")
                        st.rerun()
                    except compliance.ComplianceError as exc:
                        st.error(str(exc))


def page_cloud(user: dict) -> None:
    hero("Cloud Security", "Credential-free posture review and public storage checks.")
    st.info("🔒 ShieldFlow never asks for cloud keys or passwords. " + cloud.COMING_SOON)
    owner = owner_picker(user, "cloud_owner")
    t1, t2, t3 = st.tabs(["Posture questionnaire", "Public storage check", "Cloud accounts"])
    with t1:
        latest = cloud.latest_assessment(conn, user, owner)
        if latest:
            c = st.columns(3)
            c[0].metric("Posture score", f"{latest['score']}/100")
            c[1].metric("Level", latest["level"])
            c[2].metric("Gaps", len(latest["gaps"]))
            st.caption(f"Last answered {latest['created_at'][:16]} (UTC) · self-reported answers"
                       + (f" · provider: {latest['provider']}" if latest["provider"] else ""))
            for g in latest["gaps"]:
                st.markdown(f"{sev_badge(g['severity'])} **{g['area']}** - {escape(g['question'])}<br>"
                            f"<small>➡️ {escape(g['recommendation'])}</small>", unsafe_allow_html=True)
        else:
            st.caption("Not answered yet. It takes about 3 minutes.")
        prev = (latest or {}).get("answers", {})
        with st.form("cloud_q"):
            provider = st.text_input("Cloud provider(s) you use (just the name, e.g. AWS, Google Cloud, Azure)",
                                     value=(latest or {}).get("provider") or "")
            answers = {}
            labels = {"yes": "Yes", "no": "No", "unsure": "Not sure", "na": "N/A"}
            for qid, area, text, sev, _rec in cloud.QUESTIONS:
                answers[qid] = st.radio(f"{area}: {text}", list(cloud.ANSWERS), horizontal=True,
                                        index=list(cloud.ANSWERS).index(prev.get(qid, "unsure")),
                                        format_func=lambda a: labels[a], key=f"cq_{qid}")
            if st.form_submit_button("Save answers"):
                try:
                    res = cloud.save_assessment(conn, user, answers, provider=provider, owner_id=owner)
                    st.success(f"Saved. Posture score {res['score']}/100 ({res['level']}).")
                    st.rerun()
                except (cloud.CloudError, RateLimitError) as exc:
                    st.error(str(exc))
    with t2:
        st.write("Check whether a storage bucket/container **you own** can be listed by anyone on the internet. "
                 "ShieldFlow sends one anonymous GET through its SSRF-safe fetcher. It never downloads, writes or "
                 "deletes files and never guesses names.")
        st.caption("Supported: AWS S3, Google Cloud Storage, Azure Blob, DigitalOcean Spaces, Cloudflare R2 (https:// only).")
        if owner != user["id"]:
            st.caption("Storage checks are recorded under the person who runs them; switch to 'Me' or ask the customer.")
        else:
            url = st.text_input("Storage URL", placeholder="https://my-bucket.s3.amazonaws.com/", key="cloud_url")
            ok = st.checkbox(cloud.CHECK_TEXT, key="cloud_attest")
            if st.button("🔎 Check storage URL", key="cloud_check"):
                try:
                    r = cloud.check_storage_url(conn, user, url, attested=ok)
                    (st.error if r["severity"] == "critical" else st.success if r["result"] == "not_public" else st.info)(
                        f"{r['provider']}: {r['result'].replace('_', ' ')} - {r['detail']}")
                except (cloud.CloudError, RateLimitError) as exc:
                    st.error(str(exc))
        checks = cloud.list_storage_checks(conn, user, owner)
        if checks:
            st.dataframe(pd.DataFrame(checks)[["checked_at", "url", "provider", "result", "severity", "http_status"]],
                         hide_index=True, width="stretch")
    with t3:
        st.info("🚧 **Coming soon:** connect AWS / Google Cloud / Azure with a read-only role for automatic checks. "
                "Not available yet - nothing here is simulated.")


def page_incidents(user: dict) -> None:
    hero("Incident Management", "Create, assign and track incidents. Playbooks are guidance only.")
    summ = incidents.summary(conn, user)
    c = st.columns(4)
    c[0].metric("Active incidents", summ["active"])
    c[1].metric("Critical / high active", summ["active_by_severity"]["critical"] + summ["active_by_severity"]["high"])
    c[2].metric("Resolved", summ["resolved"])
    c[3].metric("Avg time to resolve", "-" if summ["mean_time_to_resolve_hours"] is None
                else f"{summ['mean_time_to_resolve_hours']} h")
    sugg = [a for a in workflow.list_approvals(conn, user, "pending") if a["action_type"] == "open_incident"]
    if sugg:
        st.warning(f"🚨 {len(sugg)} incident suggestion(s) from critical findings are waiting on the ✅ Approvals page. "
                   "Nothing is opened until you approve.")
    with st.expander("➕ New incident"):
        owner = owner_picker(user, "inc_owner", "Customer the incident belongs to")
        sites = [s for s in websites.list_websites(conn, user) if s["user_id"] == owner]
        with st.form("new_incident"):
            title = st.text_input("Title")
            sev = st.selectbox("Severity", incidents.SEVERITIES, index=2)
            pb = st.selectbox("Playbook (guidance)", list(incidents.PLAYBOOKS),
                              format_func=lambda k: incidents.PLAYBOOKS[k]["name"])
            site_opts = [None] + [s["id"] for s in sites]
            site_names = {None: "-", **{s["id"]: s["hostname"] for s in sites}}
            wid = st.selectbox("Website (optional)", site_opts, format_func=lambda i: site_names[i])
            assignee = st.text_input("Assigned to (name or email)")
            desc = st.text_area("What happened?")
            if st.form_submit_button("Create incident"):
                try:
                    inc = incidents.create(conn, user, title, severity=sev, playbook=pb, website_id=wid,
                                           assignee=assignee, description=desc, owner_user_id=owner)
                    st.success(f"Incident #{inc['id']} created.")
                    st.rerun()
                except incidents.IncidentError as exc:
                    st.error(str(exc))
    filt = st.radio("Show", ["active", "all"] + incidents.STATUSES, horizontal=True, key="inc_filter",
                    format_func=lambda s: s.capitalize())
    items = incidents.list_incidents(conn, user, None if filt == "all" else filt)
    st.download_button("⬇️ Incidents (CSV)", incidents.export_csv(conn, user), file_name="shieldflow-incidents.csv",
                       mime="text/csv", key="inc_csv")
    if not items:
        st.caption("No incidents here.")
    for i in items:
        label = f"#{i['id']} · {i['severity'].upper()} · {i['status']} · {md_safe(i['title'])}"
        with st.expander(label, expanded=st.session_state.get("inc_open") == i["id"]):
            det = incidents.get(conn, user, i["id"])
            st.markdown(f"{sev_badge(i['severity'])} **{escape(i['title'])}**", unsafe_allow_html=True)
            meta = f"Website: {i['hostname'] or '-'} · Assigned: {i['assignee'] or 'nobody'} · Source: {i['source']}"
            if user["role"] == "admin":
                meta += f" · Customer: {i['customer_email']}"
            st.caption(meta)
            if det["description"]:
                st.text(det["description"])
            st.markdown(f"**Playbook: {det['playbook_steps']['name']}**")
            st.caption(incidents.GUIDANCE_NOTE)
            for n, step in enumerate(det["playbook_steps"]["steps"], 1):
                st.write(f"{n}. {step}")
            st.markdown("**Timeline (UTC)**")
            for ev in det["timeline"]:
                if ev["kind"] in ("status", "severity", "assign"):
                    what = f"{ev['kind']}: {ev['from_value'] or '-'} → {ev['to_value']}"
                else:
                    what = ev["kind"]
                note = f" - {ev['note']}" if ev["note"] else ""
                st.text(f"{ev['ts'][:16].replace('T', ' ')} · {ev['actor']} · {what}{note}")
            with st.form(f"inc_upd_{i['id']}"):
                stv = st.selectbox("Status", incidents.STATUSES, index=incidents.STATUSES.index(i["status"]))
                sv = st.selectbox("Severity", incidents.SEVERITIES, index=incidents.SEVERITIES.index(i["severity"]))
                asg = st.text_input("Assigned to", value=i["assignee"] or "")
                note = st.text_area("Add a note to the timeline")
                if st.form_submit_button("Update"):
                    try:
                        incidents.update(conn, user, i["id"], status=stv, severity=sv, assignee=asg, note=note)
                        st.session_state["inc_open"] = i["id"]   # keep it open after the rerun (label changes)
                        st.success("Updated.")
                        st.rerun()
                    except incidents.IncidentError as exc:
                        st.error(str(exc))


def page_reports(user: dict) -> None:
    hero("Security Reports & Analytics", "Trends, score history, PDF/CSV downloads and scheduled reports.")
    owner = owner_picker(user, "rep_owner")
    ov = analytics.overview(conn, user, owner)
    c = st.columns(4)
    c[0].metric("Average score", "-" if ov["avg_score"] is None else f"{ov['avg_score']}/100",
                None if ov["score_change_30d"] is None else f"{ov['score_change_30d']:+d} vs 30 days")
    c[1].metric(f"Open issues ({ov['overdue_vulns']} overdue)", sum(ov["open_vulns"].values()))
    c[2].metric("Active incidents", ov["active_incidents"])
    c[3].metric("SOC 2 readiness", f"{ov['soc2_readiness']}%")
    t1, t2, t3, t4, t5 = st.tabs(["Trends", "Download PDF / CSV", "Scan reports", "Schedules", "Outbox"])
    with t1:
        period = st.radio("Group by", ["month", "week"], horizontal=True, key="rep_period")
        tr = analytics.trends(conn, user, owner, period, 6 if period == "month" else 8)
        df = pd.DataFrame(tr)
        if df["avg_score"].notna().any():
            st.markdown("**Average security score**")
            st.bar_chart(df.set_index("period")[["avg_score"]].fillna(0), y_label="score (0-100)")
        else:
            st.caption("No completed scans in this period yet.")
        st.dataframe(df.astype(object).where(df.notna(), "-").astype(str), hide_index=True, width="stretch")
        hist = analytics.score_history(conn, user, owner)
        if hist:
            st.markdown("**Score history per website**")
            hdf = pd.DataFrame(hist)
            if hdf["day"].nunique() >= 2:
                st.line_chart(hdf.pivot_table(index="day", columns="hostname", values="score", aggfunc="last"))
            else:
                st.caption("The history chart appears after scans on two different days. Latest scores:")
            st.dataframe(hdf[["day", "hostname", "score", "risk_level"]].tail(20).astype(str), hide_index=True,
                         width="stretch")
        if user["role"] == "admin":
            st.markdown("**Per-customer security scores**")
            cs = analytics.customer_scores(conn, user)
            if cs:
                st.dataframe(pd.DataFrame(cs).fillna("-").astype(str), hide_index=True, width="stretch")
            else:
                st.caption("No customers yet.")
    with t2:
        kind = st.radio("PDF report", list(analytics.KINDS), horizontal=True, key="rep_kind",
                        format_func=lambda k: {"executive": "Executive (plain language)",
                                               "technical": "Technical (every issue + fix)"}[k])
        if st.button("📄 Prepare PDF report", key="rep_make"):
            try:
                g = analytics.generate(conn, user, kind, "pdf", owner_id=owner)
                st.session_state["rep_last"] = g["id"]
                st.success(f"Report #{g['id']} ready ({g['size'] // 1024 + 1} KB). Download it below.")
            except P5_ERRORS as exc:
                st.error(str(exc))
        ds = st.selectbox("CSV data", list(analytics.CSV_DATASETS) if user["role"] == "admin"
                          else [d for d in analytics.CSV_DATASETS if d != "customer_scores"], key="rep_ds")
        try:
            st.download_button("⬇️ Download CSV", analytics.export_csv(conn, user, ds, owner),
                               file_name=f"shieldflow-{ds}.csv", mime="text/csv", key="rep_csv")
        except analytics.ReportError as exc:
            st.error(str(exc))
        gens = [g for g in analytics.list_generated(conn, user, owner) if g["format"] == "pdf"][:10]
        if gens:
            st.markdown("**Recent PDF reports**")
        for g in gens:
            r = analytics.get_generated(conn, user, g["id"])
            cc = st.columns([3, 1])
            cc[0].write(f"#{g['id']} · {g['title']} · {g['source']} · {g['created_at'][:16]} (UTC)")
            cc[1].download_button("Download", bytes(r["content"]), file_name=analytics.filename(r),
                                  mime="application/pdf", key=f"gen{g['id']}")
    with t3:
        scans = [s for s in workflow.list_scans(conn, user) if s["status"] == "completed"]
        if not scans:
            st.info("No completed scans yet.")
        for s in scans[:50]:
            c1, c2 = st.columns([3, 1])
            c1.write(f"#{s['id']} · {s['hostname']} · {s['started_at']} (UTC) · score {s['score']} · {s['risk_level']}")
            summ = workflow.get_summary(conn, user, s["id"])
            if summ:
                c1.caption(f"Executive summary · {summ['mode']}")
                c1.text(summ["summary"])
            c2.download_button("Download", workflow.get_report(conn, user, s["id"]),
                               file_name=f"shieldflow-report-scan-{s['id']}.html", mime="text/html", key=f"r{s['id']}")
    with t4:
        st.caption("The Reporting Agent builds the PDF on schedule; delivering it always needs your approval "
                   "(✅ Approvals). " + outbox.mode_label() + ".")
        with st.form("new_sched"):
            sk = st.selectbox("Report", list(analytics.KINDS))
            owner_row = auth.get_user(conn, owner) or user
            freq_opts = (["monthly", "weekly"] if owner_row["role"] == "admin"
                         else [f for f in ("monthly", "weekly") if f in plans.limits_for(conn, owner_row)["report_frequencies"]])
            sf = st.selectbox("How often", freq_opts)
            if user["role"] == "admin":
                to = st.text_input("Send to (email)", value="")
            else:
                st.text(f"Send to: {user['email']} (your account email)")
                to = user["email"]
            if st.form_submit_button("Create schedule"):
                try:
                    create_schedule(conn, user, kind=sk, frequency=sf, recipient_email=to or None, owner_id=owner)
                    st.success("Schedule created. The first report is prepared on the next scheduler check "
                               "(or press 'Run now').")
                    st.rerun()
                except (ScheduleError, analytics.ReportError, RateLimitError) as exc:
                    st.error(str(exc))
        for s in list_schedules(conn, user):
            with st.container(border=True):
                st.text(f"#{s['id']} · {s['frequency']} {s['kind']} → {s['recipient_email']} · "
                        f"{'active' if s['active'] else 'paused'} · next {s['next_run_at'][:16]} (UTC)")
                if user["role"] == "admin":
                    st.caption(f"Customer: {s['owner_email']}")
                b = st.columns(3)
                if b[0].button("▶️ Run now", key=f"srun{s['id']}"):
                    try:
                        res = run_now(conn, user, s["id"])
                        st.success(f"Report #{res['report_id']} built. " + ("Delivery is waiting on the Approvals page."
                                   if res["delivery_proposed"] else "A delivery is already waiting for approval."))
                    except (ScheduleError, RateLimitError) as exc:
                        st.error(str(exc))
                if b[1].button("⏸️ Pause" if s["active"] else "▶️ Resume", key=f"stog{s['id']}"):
                    try:
                        set_active(conn, user, s["id"], not s["active"])
                        st.rerun()
                    except (ScheduleError, RateLimitError) as exc:
                        st.error(str(exc))
                if b[2].button("🗑️ Delete", key=f"sdel{s['id']}"):
                    delete_schedule(conn, user, s["id"])
                    st.rerun()
    with t5:
        (st.warning if outbox.sending_enabled() else st.info)("📮 " + outbox.mode_label() + ".")
        ob = outbox.list_outbox(conn, user)
        if not ob:
            st.caption("Outbox is empty. Approved email drafts and report deliveries appear here.")
        for o in ob[:50]:
            with st.container(border=True):
                st.text(f"#{o['id']} · {o['status'].upper()} · to {o['to_email']} · {o['created_at'][:16]} (UTC)")
                st.caption(o["detail"] or "")
                st.code(f"Subject: {o['subject']}\n\n{o['body']}", language=None)


def page_modules(_user: dict) -> None:
    hero("All 10 Modules", "Honest status: only what is marked Working actually works today.")
    cols = st.columns(2)
    for i, m in enumerate(MODULES):
        live = m["status"] == LIVE
        badge = f"<span class='sf-badge {'sf-live' if live else 'sf-soon'}'>{m['status']}" + \
                ("" if live else f" · planned Phase {m['phase']}") + "</span>"
        cols[i % 2].markdown(f"<div class='sf-card'><b>{i + 1}. {m['name']}</b> {badge}<br>"
                             f"<small>{m['summary']}</small></div>", unsafe_allow_html=True)


def page_coming_soon(module: dict) -> None:
    hero(module["name"], "Coming soon")
    st.info(f"🚧 **Coming soon** (planned for Phase {module['phase']}). This module is not working yet - "
            f"nothing here is simulated.\n\n{module['summary']}")


# ---------------------------------------------------------------- router
user = current_user()
if not user:
    login_page()
    st.stop()

with st.sidebar:
    st.markdown(f"## 🛡️ {APP_NAME}")
    st.caption(f"v{__version__} · Phase 5 · CAD · {ai_badge()}")
    st.write(f"**{user['email']}**  \nRole: `{user['role']}`")
    _sub = billing.get_subscription(conn, user) if user["role"] != "admin" else None
    if _sub:
        if _sub["status"] == "trialing":
            st.info(f"Free trial of {_sub['plan_name']} until {(_sub['trial_end'] or '')[:10]}. "
                    "Choose 'Billing & Plan' to pay.")
        elif _sub["status"] in ("past_due", "paused", "canceled"):
            st.warning(f"Subscription {_sub['status'].replace('_', ' ')} - read-only. See 'Billing & Plan'.")
    pages = {}
    if user["role"] == "admin":
        pages["📊 Business Dashboard"] = page_business
    pages.update({"🏠 Overview": page_overview, "🌐 My Websites": page_websites,
                  "🔍 Scans & Findings": page_scan, "📧 Email Security": page_email,
                  "🛠️ Vulnerabilities": page_vulns, "⚖️ Risk Register": page_risks,
                  "🛰️ Threat Intelligence": page_threats, "💬 Security Assistant": page_assistant,
                  "📋 Compliance": page_compliance, "☁️ Cloud Security": page_cloud,
                  "🚨 Incidents": page_incidents, "📈 Reports & Analytics": page_reports,
                  "✅ Approvals": page_approvals, "📝 Tasks & Drafts": page_tasks, "🤖 AI Agents": page_agents})
    if user["role"] == "admin":
        pages.update({"👥 Customers": page_customers, "📜 Audit Log": page_audit})
    pages["🧩 All 10 Modules"] = page_modules
    pages["💳 Billing & Plan"] = page_billing
    pages["🔑 My Account"] = page_account
    choice = st.radio("Navigate", list(pages), label_visibility="collapsed")
    st.markdown("---")
    st.markdown("**Modules**")
    module_names = ["—"] + [m["name"] for m in MODULES]
    for i, m in enumerate(MODULES):
        tag = "🟢" if m["status"] == LIVE else "⚪ Coming soon ·"
        st.caption(f"{tag} {m['name']}")
    open_module = st.selectbox("Open a module", module_names)
    st.markdown("---")
    if st.button("Log out"):
        token = (st.session_state.get("auth") or {}).get("token")
        if token:
            auth.revoke_session(conn, token, settings.secret_key)
        audit.log(conn, "auth.logout", user=user)
        st.session_state.clear()
        st.session_state["logged_out"] = True
        st.session_state["clear_cookie"] = True
        st.rerun()

if st.session_state.pop("set_cookie", None):
    _cookie_script(st.session_state["auth"]["token"], settings.session_hours * 3600)

LIVE_PAGES = {"website": page_scan, "email": page_email, "vuln_mgmt": page_vulns, "risk": page_risks,
              "chatbot": page_assistant, "threat_intel": page_threats, "compliance": page_compliance,
              "cloud": page_cloud, "incidents": page_incidents, "reports": page_reports}
try:
    if open_module != "—":
        mod = next(m for m in MODULES if m["name"] == open_module)
        if mod["status"] == LIVE and mod["key"] in LIVE_PAGES:
            LIVE_PAGES[mod["key"]](user)
        else:
            page_coming_soon(mod)
    else:
        pages[choice](user)
except (billing.BillingError, accounts.AccountError, payments.PaymentError, workflow.WorkflowError,
        RateLimitError) + P5_ERRORS as exc:
    st.error(str(exc))
conn.close()
