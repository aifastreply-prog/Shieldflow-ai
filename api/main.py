"""ShieldFlow AI REST API (FastAPI).

Run:   uvicorn api.main:app --host 0.0.0.0 --port 8000
Docs:  http://localhost:8000/docs
Auth:  POST /api/auth/login -> {"token": ...}; then send header
       Authorization: Bearer <token>
"""
from __future__ import annotations

import sqlite3
from typing import Iterator, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from fastapi.responses import PlainTextResponse, Response
from shieldflow import (APP_NAME, __version__, accounts, analytics, audit, auth, billing, cloud, compliance,
                        email_security, incidents, llm, outbox, payments, plans, risk, scheduler, stats, tax,
                        threat_intel, vulns, websites, workflow)
from shieldflow.agents import reporting as report_sched
from shieldflow.agents import CustomerSupportAgent, GateViolation
from shieldflow.agents.automation import draft_renewal_reminders
from shieldflow.config import get_settings
from shieldflow.db import rows
from shieldflow.modules import MODULES
from shieldflow.ratelimit import RateLimitError
from shieldflow.services import get_conn

app = FastAPI(title=f"{APP_NAME} API", version=__version__,
              description="Phase 5. Passive website + email (DNS) checks, seven agents in a controlled workflow, optional AI "
                          "(rule-based without a key), plans with limits, subscriptions, invoices (CAD) and payments "
                          "(Stripe TEST mode or a clearly labelled simulated provider). Live Stripe keys are refused "
                          "unless ALLOW_LIVE_PAYMENTS=true. Nothing changes or is sent without human approval.")


@app.exception_handler(plans.PlanLimitError)
def _plan_limit(_request, exc):
    return JSONResponse(status_code=402, content={"detail": str(exc)})


@app.exception_handler(billing.BillingError)
def _billing_error(_request, exc):
    return JSONResponse(status_code=400, content={"detail": str(exc)})


@app.exception_handler(accounts.AccountError)
def _account_error(_request, exc):
    return JSONResponse(status_code=400, content={"detail": str(exc)})


@app.exception_handler(payments.LiveKeyRefused)
def _live_refused(_request, exc):
    return JSONResponse(status_code=503, content={"detail": str(exc)})


@app.exception_handler(payments.PaymentError)
def _payment_error(_request, exc):
    return JSONResponse(status_code=400, content={"detail": str(exc)})


# ---------------- dependencies ----------------

def db() -> Iterator[sqlite3.Connection]:
    conn = get_conn()
    try:
        yield conn
    finally:
        conn.close()


def _token(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Missing bearer token.")
    return authorization.split(" ", 1)[1].strip()


def current_user(authorization: str | None = Header(default=None),
                 conn: sqlite3.Connection = Depends(db)) -> dict:
    user = auth.user_from_token(conn, _token(authorization), get_settings().secret_key)
    if not user:
        raise HTTPException(401, "Invalid or expired session.")
    return user


def admin_user(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "Admin access required.")
    return user


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


# ---------------- request bodies ----------------

class RegisterIn(BaseModel):
    email: str
    password: str
    full_name: str = ""
    company: str = ""
    plan: Literal["starter", "professional", "business"] = "starter"


class LoginIn(BaseModel):
    email: str
    password: str


class WebsiteIn(BaseModel):
    url: str = Field(max_length=2048)
    attest_ownership: bool = Field(description="Must be true: you own the site or have written permission.")


class VerifyIn(BaseModel):
    method: Literal["dns", "file"]


class DecisionIn(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str = ""


# ---------------- public ----------------

@app.get("/health")
def health():
    return {"status": "ok", "app": APP_NAME, "version": __version__}


@app.get("/api/modules")
def list_modules():
    return MODULES


@app.get("/api/plans")
def list_plans(conn: sqlite3.Connection = Depends(db)):
    return rows(conn.execute("SELECT * FROM plans ORDER BY price_cad_cents IS NULL, price_cad_cents"))


@app.post("/api/auth/register", status_code=201)
def register(body: RegisterIn, request: Request, conn: sqlite3.Connection = Depends(db)):
    try:
        user = auth.create_user(conn, body.email, body.password, role="customer", full_name=body.full_name,
                                company=body.company, plan_code=body.plan, ip=client_ip(request))
    except auth.AuthError as exc:
        raise HTTPException(400, str(exc))
    return {"user": user, "billing": f"{plans.TRIAL_DAYS}-day free trial started - no card taken. "
                                     "Pay with POST /api/billing/checkout."}


@app.post("/api/auth/login")
def login(body: LoginIn, request: Request, conn: sqlite3.Connection = Depends(db)):
    try:
        user = auth.authenticate(conn, body.email, body.password, ip=client_ip(request))
    except auth.AuthError as exc:
        raise HTTPException(401, str(exc))
    s = get_settings()
    return {"token": auth.create_session(conn, user, s.secret_key, s.session_hours), "user": user}


@app.post("/api/auth/logout")
def logout(authorization: str | None = Header(default=None), user: dict = Depends(current_user),
           conn: sqlite3.Connection = Depends(db)):
    auth.revoke_session(conn, _token(authorization), get_settings().secret_key)
    audit.log(conn, "auth.logout", user=user)
    return {"ok": True}


@app.get("/api/me")
def me(user: dict = Depends(current_user)):
    return user


# ---------------- websites & scans ----------------

@app.get("/api/websites")
def get_websites(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return websites.list_websites(conn, user)


@app.post("/api/websites", status_code=201)
def add_website(body: WebsiteIn, request: Request, user: dict = Depends(current_user),
                conn: sqlite3.Connection = Depends(db)):
    try:
        return websites.add_website(conn, user, body.url, body.attest_ownership, ip=client_ip(request))
    except websites.WebsiteError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/websites/{website_id}/verification")
def verification_instructions(website_id: int, user: dict = Depends(current_user),
                              conn: sqlite3.Connection = Depends(db)):
    try:
        site = websites.get_website(conn, user, website_id)
    except websites.WebsiteError as exc:
        raise HTTPException(404, str(exc))
    value = websites.expected_value(site)
    return {"verified": bool(site["verified"]),
            "dns": {"type": "TXT", "name": f"_shieldflow-verify.{site['hostname']}", "value": value},
            "file": {"url": f"https://{site['hostname']}{websites.WELL_KNOWN_PATH}", "content": value}}


@app.post("/api/websites/{website_id}/verify")
def verify(website_id: int, body: VerifyIn, request: Request, user: dict = Depends(current_user),
           conn: sqlite3.Connection = Depends(db)):
    try:
        ok = websites.verify_website(conn, user, website_id, body.method, ip=client_ip(request))
    except websites.WebsiteError as exc:
        raise HTTPException(404, str(exc))
    return {"verified": ok}


@app.post("/api/websites/{website_id}/scan")
def scan(website_id: int, request: Request, user: dict = Depends(current_user),
         conn: sqlite3.Connection = Depends(db)):
    try:
        return workflow.run_scan(conn, user, website_id, get_settings(), ip=client_ip(request))
    except websites.WebsiteError as exc:
        raise HTTPException(404, str(exc))
    except plans.PlanLimitError as exc:
        raise HTTPException(402, str(exc))
    except RateLimitError as exc:
        raise HTTPException(429, str(exc))


@app.get("/api/scans")
def scans(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return workflow.list_scans(conn, user)


@app.get("/api/scans/{scan_id}")
def scan_detail(scan_id: int, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    try:
        return {"scan": workflow.get_scan(conn, user, scan_id),
                "findings": workflow.list_findings(conn, user, scan_id)}
    except workflow.WorkflowError as exc:
        raise HTTPException(404, str(exc))


@app.get("/api/scans/{scan_id}/report", response_class=HTMLResponse)
def scan_report(scan_id: int, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    try:
        return HTMLResponse(workflow.get_report(conn, user, scan_id))
    except workflow.WorkflowError as exc:
        raise HTTPException(404, str(exc))


# ---------------- approvals ----------------

@app.get("/api/approvals")
def approvals(status: str | None = "pending", user: dict = Depends(current_user),
              conn: sqlite3.Connection = Depends(db)):
    return workflow.list_approvals(conn, user, status)


@app.post("/api/approvals/{approval_id}/decision")
def decide(approval_id: int, body: DecisionIn, request: Request, user: dict = Depends(current_user),
           conn: sqlite3.Connection = Depends(db)):
    try:
        return workflow.decide_approval(conn, user, approval_id, body.decision, body.note, ip=client_ip(request))
    except workflow.WorkflowError as exc:
        msg = str(exc)
        raise HTTPException(404 if "not found" in msg.lower() and "apply" not in msg else
                            403 if "Only an admin" in msg else 400, msg)


# ---------------- admin ----------------

@app.get("/api/admin/stats")
def admin_stats(user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    return stats.business_stats(conn, user, get_settings().monthly_expenses_cad_cents)


@app.get("/api/admin/audit")
def admin_audit(limit: int = 200, user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    return audit.list_entries(conn, user, min(limit, 1000))


@app.get("/api/admin/customers")
def admin_customers(user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    return accounts.list_customers(conn, user)


# ================= Phase 2 =================

class EmailCheckIn(BaseModel):
    domain: str | None = Field(default=None, description="Website host name or the same without 'www.'")
    dkim_selectors: list[str] = Field(default_factory=list, max_length=5)


class VulnUpdateIn(BaseModel):
    status: Literal["open", "in_progress", "accepted_risk", "fixed"] | None = None
    owner: str | None = Field(default=None, max_length=120)
    due_date: str | None = Field(default=None, description="YYYY-MM-DD")
    note: str = Field(default="", max_length=300)


class RiskIn(BaseModel):
    title: str = Field(max_length=200)
    description: str = Field(default="", max_length=2000)
    category: str = "Technical"
    likelihood: int = Field(ge=1, le=5)
    impact: int = Field(ge=1, le=5)
    treatment: Literal["mitigate", "accept", "transfer", "avoid"] = "mitigate"
    owner: str = Field(default="", max_length=120)
    website_id: int | None = None


class RiskUpdateIn(BaseModel):
    likelihood: int | None = Field(default=None, ge=1, le=5)
    impact: int | None = Field(default=None, ge=1, le=5)
    status: Literal["open", "mitigating", "accepted", "closed"] | None = None
    treatment: Literal["mitigate", "accept", "transfer", "avoid"] | None = None
    owner: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=2000)


class ScheduleIn(BaseModel):
    schedule: Literal["off", "daily", "weekly"]


@app.delete("/api/websites/{website_id}")
def delete_website(website_id: int, confirm: str, request: Request, user: dict = Depends(current_user),
                   conn: sqlite3.Connection = Depends(db)):
    """Delete a website and its scan data. `confirm` must equal the website's host name."""
    try:
        websites.delete_website(conn, user, website_id, confirm, ip=client_ip(request))
    except websites.WebsiteError as exc:
        raise HTTPException(404 if "not found" in str(exc) else 400, str(exc))
    return {"deleted": website_id}


@app.put("/api/websites/{website_id}/schedule")
def set_schedule(website_id: int, body: ScheduleIn, request: Request, user: dict = Depends(current_user),
                 conn: sqlite3.Connection = Depends(db)):
    try:
        return websites.set_schedule(conn, user, website_id, body.schedule, ip=client_ip(request))
    except websites.WebsiteError as exc:
        raise HTTPException(404, str(exc))


@app.post("/api/websites/{website_id}/email-check")
def email_check(website_id: int, body: EmailCheckIn, request: Request, user: dict = Depends(current_user),
                conn: sqlite3.Connection = Depends(db)):
    try:
        chk = email_security.run_email_check(conn, user, website_id, body.domain, body.dkim_selectors or None,
                                             ip=client_ip(request))
        return {"check": chk, "findings": email_security.get_check(conn, user, chk["id"])[1]}
    except websites.WebsiteError as exc:
        raise HTTPException(404, str(exc))
    except email_security.EmailCheckError as exc:
        raise HTTPException(400, str(exc))
    except plans.PlanLimitError as exc:
        raise HTTPException(402, str(exc))
    except RateLimitError as exc:
        raise HTTPException(429, str(exc))


@app.get("/api/email-checks")
def email_checks(website_id: int | None = None, user: dict = Depends(current_user),
                 conn: sqlite3.Connection = Depends(db)):
    return email_security.list_checks(conn, user, website_id)


@app.get("/api/email-checks/{check_id}")
def email_check_detail(check_id: int, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    try:
        chk, findings = email_security.get_check(conn, user, check_id)
    except email_security.EmailCheckError as exc:
        raise HTTPException(404, str(exc))
    return {"check": chk, "findings": findings}


@app.get("/api/vulnerabilities")
def vulnerabilities(status: str | None = None, website_id: int | None = None, user: dict = Depends(current_user),
                    conn: sqlite3.Connection = Depends(db)):
    return {"summary": vulns.summary(conn, user), "items": vulns.list_vulns(conn, user, status, website_id)}


@app.get("/api/vulnerabilities/{vuln_id}")
def vulnerability(vuln_id: int, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    try:
        v, history = vulns.get_vuln(conn, user, vuln_id)
    except vulns.VulnError as exc:
        raise HTTPException(404, str(exc))
    return {"vulnerability": v, "history": history}


@app.patch("/api/vulnerabilities/{vuln_id}")
def update_vulnerability(vuln_id: int, body: VulnUpdateIn, request: Request, user: dict = Depends(current_user),
                         conn: sqlite3.Connection = Depends(db)):
    try:
        return vulns.update_vuln(conn, user, vuln_id, status=body.status, owner=body.owner, due_date=body.due_date,
                                 note=body.note, ip=client_ip(request))
    except vulns.VulnError as exc:
        raise HTTPException(404 if "not found" in str(exc) else 400, str(exc))


@app.get("/api/risks")
def risks(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return {"summary": risk.summary(conn, user), "items": risk.list_risks(conn, user)}


@app.get("/api/risks/heatmap")
def risk_heatmap(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return {"rows": "impact 1..5", "columns": "likelihood 1..5", "matrix": risk.heat_map(conn, user)}


@app.post("/api/risks", status_code=201)
def create_risk(body: RiskIn, request: Request, user: dict = Depends(current_user),
                conn: sqlite3.Connection = Depends(db)):
    try:
        return risk.create_risk(conn, user, body.title, likelihood=body.likelihood, impact=body.impact,
                                description=body.description, category=body.category, treatment=body.treatment,
                                owner=body.owner, website_id=body.website_id, ip=client_ip(request))
    except websites.WebsiteError as exc:
        raise HTTPException(404, str(exc))
    except risk.RiskError as exc:
        raise HTTPException(400, str(exc))


@app.patch("/api/risks/{risk_id}")
def update_risk(risk_id: int, body: RiskUpdateIn, request: Request, user: dict = Depends(current_user),
                conn: sqlite3.Connection = Depends(db)):
    try:
        return risk.update_risk(conn, user, risk_id, ip=client_ip(request), **body.model_dump())
    except risk.RiskError as exc:
        raise HTTPException(404 if "not found" in str(exc) else 400, str(exc))


@app.post("/api/admin/run-due-scans")
def run_due_scans(user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    """Run scheduled scans that are due now (useful after the host was asleep)."""
    audit.log(conn, "schedule.manual_trigger", user=user)
    return {"results": scheduler.run_due_scans(conn, get_settings())}


@app.post("/api/cron/run-due-scans")
def cron_run_due_scans(x_cron_token: str | None = Header(default=None), conn: sqlite3.Connection = Depends(db)):
    """For an external pinger/cron. Disabled unless the CRON_TOKEN secret is set."""
    import hmac
    import os

    expected = os.environ.get("CRON_TOKEN", "")
    if len(expected) < 24:
        raise HTTPException(404, "Not enabled.")
    if not x_cron_token or not hmac.compare_digest(x_cron_token, expected):
        raise HTTPException(403, "Bad token.")
    return {"results": scheduler.run_due_scans(conn, get_settings())}


# ---------------- Phase 3: agents, assistant, threat intelligence ----------------

class ChatIn(BaseModel):
    question: str = Field(min_length=1, max_length=1000)


@app.get("/api/ai/status")
def ai_status(user: dict = Depends(current_user)):
    client = llm.get_llm()
    return {"mode": llm.mode_label(client), "ai_enabled": client is not None}


@app.get("/api/agents")
def agents(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return {"ai_mode": llm.mode_label(llm.get_llm()), "agents": workflow.agents_status(conn, user)}


@app.get("/api/agent-runs")
def agent_runs(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return workflow.list_runs(conn, user)


@app.get("/api/agent-runs/{run_id}")
def agent_run(run_id: int, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    try:
        return workflow.get_run(conn, user, run_id)
    except workflow.WorkflowError as exc:
        raise HTTPException(404, str(exc))


@app.get("/api/scans/{scan_id}/summary")
def scan_summary(scan_id: int, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    try:
        return workflow.get_summary(conn, user, scan_id) or {}
    except workflow.WorkflowError as exc:
        raise HTTPException(404, str(exc))


@app.get("/api/tasks")
def tasks(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return workflow.list_tasks(conn, user)


@app.post("/api/assistant/chat")
def assistant_chat(body: ChatIn, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    try:
        return CustomerSupportAgent(conn, llm.get_llm()).ask(user, body.question)
    except llm.LLMRateLimited as exc:
        raise HTTPException(429, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/assistant/history")
def assistant_history(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return CustomerSupportAgent(conn).history(user)


@app.get("/api/threat-intel")
def threat_matches(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return {"feed": threat_intel.feed_status(), "matches": workflow.list_threat_matches(conn, user)}


@app.post("/api/admin/threat-intel/refresh")
def threat_refresh(user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    try:
        status = threat_intel.refresh()
    except threat_intel.FeedUnavailable as exc:
        audit.log(conn, "threat_intel.refresh_failed", user=user, details=str(exc))
        raise HTTPException(503, "feed unavailable")
    audit.log(conn, "threat_intel.refresh", user=user, details=status)
    return status


@app.post("/api/admin/automation/reminder-drafts")
def reminder_drafts(request: Request, user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    """Creates email DRAFTS as pending approvals. Nothing is ever sent."""
    try:
        return draft_renewal_reminders(conn, user, ip=client_ip(request))
    except GateViolation as exc:
        raise HTTPException(400, str(exc))


# ================= Phase 4: plans, accounts, billing, payments =================

class ProfileIn(BaseModel):
    full_name: str = ""
    company: str = ""
    province: str = "ON"


class PasswordIn(BaseModel):
    current_password: str
    new_password: str


class ResetIn(BaseModel):
    email: str
    code: str
    new_password: str


class DeleteRequestIn(BaseModel):
    confirm_email: str


class PlanIn(BaseModel):
    plan: Literal["starter", "professional", "business"]


class CancelIn(BaseModel):
    reason: str
    comment: str = ""
    confirm: bool = False


class RefundIn(BaseModel):
    reason: str = Field(min_length=3, max_length=300)


class SuspendIn(BaseModel):
    reason: str = ""


class AdminPlanIn(BaseModel):
    plan: Literal["starter", "professional", "business", "enterprise"]
    reason: str
    price_cad: float | None = Field(default=None, ge=0, description="Required for Enterprise (CAD per month).")


class StatusIn(BaseModel):
    note: str = ""


class ExpenseIn(BaseModel):
    month: str = Field(description="YYYY-MM")
    category: str
    amount_cad: float = Field(ge=0)
    description: str = ""


def _provider_for(sub: dict | None):
    return payments.get_provider() if sub and sub.get("provider") == "stripe" else None


@app.get("/api/plans/limits")
def plan_limits():
    return {"limits": plans.LIMITS, "trial_days": plans.TRIAL_DAYS, "tax": {
        "enabled": tax.enabled(), "default_province": tax.default_province(), "note": tax.SMALL_SUPPLIER_NOTE}}


@app.get("/api/me/profile")
def my_profile(user: dict = Depends(current_user)):
    return user


@app.patch("/api/me/profile")
def update_my_profile(body: ProfileIn, request: Request, user: dict = Depends(current_user),
                      conn: sqlite3.Connection = Depends(db)):
    return accounts.update_profile(conn, user, full_name=body.full_name, company=body.company,
                                   province=body.province, ip=client_ip(request))


@app.post("/api/me/password")
def change_my_password(body: PasswordIn, request: Request, user: dict = Depends(current_user),
                       conn: sqlite3.Connection = Depends(db)):
    try:
        auth.change_password(conn, user, body.current_password, body.new_password, ip=client_ip(request))
    except auth.AuthError as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True, "note": "Password changed. All sessions were logged out - log in again."}


@app.get("/api/me/export")
def export_my_data(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    audit.log(conn, "account.export", user=user)
    return accounts.export_data(conn, user)


@app.post("/api/me/delete-request", status_code=201)
def request_my_deletion(body: DeleteRequestIn, request: Request, user: dict = Depends(current_user),
                        conn: sqlite3.Connection = Depends(db)):
    aid = accounts.request_deletion(conn, user, body.confirm_email, ip=client_ip(request))
    return {"approval_id": aid, "status": "pending admin approval"}


@app.post("/api/auth/reset-password")
def reset_password(body: ResetIn, request: Request, conn: sqlite3.Connection = Depends(db)):
    try:
        accounts.reset_password_with_code(conn, body.email, body.code, body.new_password, ip=client_ip(request))
    except auth.AuthError as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True}


@app.get("/api/billing/subscription")
def my_subscription(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    sub = billing.get_subscription(conn, user)
    return {"payments": payments.mode(), "subscription": sub,
            "limits": plans.LIMITS[sub["plan_code"]] if sub else None, "usage": plans.usage(conn, user),
            "history": billing.history(conn, user)}


@app.post("/api/billing/checkout")
def checkout(body: PlanIn, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    """Simulated provider: returns a session to confirm with /api/billing/checkout/{id}/simulate-pay.
    Stripe (test mode): returns the Stripe Checkout URL to open."""
    out = payments.get_provider().checkout(conn, user, body.plan)
    out["provider_label"] = payments.mode()["label"]
    return out


@app.post("/api/billing/checkout/{session_id}/simulate-pay")
def simulate_pay(session_id: str, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    prov = payments.get_provider()
    if not isinstance(prov, payments.SimulatedProvider):
        raise HTTPException(400, "Only available in simulated mode (no Stripe key). Pay on the Stripe page.")
    return {"subscription": prov.complete(conn, user, session_id), "note": payments.SIMULATED_LABEL}


@app.post("/api/billing/portal")
def billing_portal(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return {"url": payments.get_provider().portal(conn, user)}


@app.post("/api/billing/sync")
def billing_sync(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    """Polling fallback when Stripe webhooks can't reach the app (e.g. Streamlit hosting)."""
    return {"result": payments.get_provider().sync(conn, user), "subscription": billing.get_subscription(conn, user)}


@app.post("/api/billing/change-plan")
def change_plan(body: PlanIn, request: Request, user: dict = Depends(current_user),
                conn: sqlite3.Connection = Depends(db)):
    return billing.change_plan(conn, user, body.plan, ip=client_ip(request))


@app.post("/api/billing/cancel")
def cancel_subscription(body: CancelIn, request: Request, user: dict = Depends(current_user),
                        conn: sqlite3.Connection = Depends(db)):
    sub = billing.get_subscription(conn, user)
    out = billing.cancel(conn, user, body.reason, body.comment, confirm=body.confirm, ip=client_ip(request),
                         provider=_provider_for(sub))
    out["retention_offer"] = billing.RETENTION_OFFER
    return out


@app.get("/api/billing/cancel-reasons")
def cancel_reasons():
    return {"reasons": billing.CANCEL_REASONS, "retention_offer": billing.RETENTION_OFFER}


@app.post("/api/billing/resume")
def resume_subscription(request: Request, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    sub = billing.get_subscription(conn, user)
    return billing.resume(conn, user, ip=client_ip(request), provider=_provider_for(sub))


@app.get("/api/billing/invoices")
def invoices(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return billing.list_invoices(conn, user)


def _invoice(conn, user, invoice_id):
    try:
        return billing.get_invoice(conn, user, invoice_id)
    except billing.BillingError as exc:
        raise HTTPException(404, str(exc))


@app.get("/api/billing/invoices/{invoice_id}")
def invoice(invoice_id: int, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return _invoice(conn, user, invoice_id)


@app.get("/api/billing/invoices/{invoice_id}/html", response_class=HTMLResponse)
def invoice_html(invoice_id: int, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return billing.render_invoice_html(_invoice(conn, user, invoice_id))


@app.post("/api/billing/invoices/{invoice_id}/pay")
def pay_invoice(invoice_id: int, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    _invoice(conn, user, invoice_id)
    return billing.pay_open_invoice(conn, user, invoice_id)


@app.post("/api/billing/invoices/{invoice_id}/refund-request", status_code=201)
def refund_request(invoice_id: int, body: RefundIn, request: Request, user: dict = Depends(current_user),
                   conn: sqlite3.Connection = Depends(db)):
    _invoice(conn, user, invoice_id)
    aid = billing.request_refund(conn, user, invoice_id, body.reason, ip=client_ip(request))
    return {"approval_id": aid, "status": "pending admin approval", "note": "No money moves automatically."}


@app.post("/api/stripe/webhook")
async def stripe_webhook(request: Request, stripe_signature: str | None = Header(default=None),
                         conn: sqlite3.Connection = Depends(db)):
    """Stripe calls this (host the API somewhere public). Signature is verified with STRIPE_WEBHOOK_SECRET."""
    payload = await request.body()
    try:
        return payments.handle_webhook(conn, payload, stripe_signature or "")
    except payments.LiveKeyRefused as exc:
        raise HTTPException(503, str(exc))
    except payments.PaymentError as exc:
        raise HTTPException(400, str(exc))


# ---------------- Phase 4 admin ----------------

@app.post("/api/admin/users/{user_id}/suspend")
def suspend_user(user_id: int, body: SuspendIn, request: Request, user: dict = Depends(admin_user),
                 conn: sqlite3.Connection = Depends(db)):
    return accounts.set_active(conn, user, user_id, False, body.reason, ip=client_ip(request))


@app.post("/api/admin/users/{user_id}/reactivate")
def reactivate_user(user_id: int, body: SuspendIn, request: Request, user: dict = Depends(admin_user),
                    conn: sqlite3.Connection = Depends(db)):
    return accounts.set_active(conn, user, user_id, True, body.reason, ip=client_ip(request))


@app.post("/api/admin/users/{user_id}/reset-code")
def reset_code(user_id: int, request: Request, user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    code = accounts.create_reset_code(conn, user, user_id, ip=client_ip(request))
    return {"code": code, "expires_minutes": accounts.RESET_MINUTES,
            "note": "Shown once. Give it to the customer yourself - ShieldFlow sends no email."}


@app.post("/api/admin/users/{user_id}/plan-change-request", status_code=201)
def admin_plan_change(user_id: int, body: AdminPlanIn, request: Request, user: dict = Depends(admin_user),
                      conn: sqlite3.Connection = Depends(db)):
    price = int(round(body.price_cad * 100)) if body.price_cad else None
    aid = accounts.request_plan_change(conn, user, user_id, body.plan, body.reason, price, ip=client_ip(request))
    return {"approval_id": aid, "status": "pending approval"}


@app.post("/api/admin/users/{user_id}/pause")
def pause_user(user_id: int, body: StatusIn, user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    return billing.set_status(conn, user, user_id, "paused", body.note)


@app.post("/api/admin/users/{user_id}/resume")
def unpause_user(user_id: int, body: StatusIn, user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    return billing.set_status(conn, user, user_id, "active", body.note)


@app.get("/api/admin/revenue")
def admin_revenue(user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    s = stats.business_stats(conn, user, get_settings().monthly_expenses_cad_cents)
    keys = ("mrr_cents", "arr_cents", "active_subscriptions", "trialing_subscriptions", "past_due_subscriptions",
            "paused_subscriptions", "canceled_subscriptions", "canceling_at_period_end", "churned_this_month",
            "churn_rate_pct", "new_customers_this_month", "revenue_this_month_cents", "tax_collected_this_month_cents",
            "revenue_all_time_cents", "refunded_cents", "open_invoices", "monthly_expenses_cents", "expenses_source",
            "estimated_profit_cents", "revenue_by_month", "plan_mix", "month")
    return {k: s.get(k) for k in keys} | {"payments": payments.mode()}


@app.get("/api/admin/activity")
def admin_activity(limit: int = 100, user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    return stats.customer_activity(conn, user, min(limit, 500))


@app.get("/api/admin/expenses")
def get_expenses(month: str | None = None, user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    return stats.list_expenses(conn, user, month)


@app.post("/api/admin/expenses", status_code=201)
def add_expense(body: ExpenseIn, user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    try:
        return {"id": stats.add_expense(conn, user, body.month, body.category, int(round(body.amount_cad * 100)),
                                        body.description)}
    except stats.ExpenseError as exc:
        raise HTTPException(400, str(exc))


@app.delete("/api/admin/expenses/{expense_id}")
def remove_expense(expense_id: int, user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    stats.delete_expense(conn, user, expense_id)
    return {"deleted": expense_id}


@app.post("/api/admin/billing/run-lifecycle")
def run_lifecycle(user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    out = billing.run_lifecycle(conn)
    audit.log(conn, "billing.lifecycle_run", user=user, details={"changes": len(out)})
    return {"changes": out}


# ================= Phase 5: compliance, cloud, incidents, reports & automation =================

@app.exception_handler(compliance.ComplianceError)
@app.exception_handler(cloud.CloudError)
@app.exception_handler(incidents.IncidentError)
@app.exception_handler(analytics.ReportError)
@app.exception_handler(report_sched.ScheduleError)
@app.exception_handler(outbox.OutboxError)
def _phase5_error(_request, exc):
    msg = str(exc)
    return JSONResponse(status_code=404 if "not found" in msg.lower() else 400, content={"detail": msg})


class ControlIn(BaseModel):
    status: Literal["not_started", "in_progress", "implemented", "not_applicable"]
    evidence_note: str = Field(default="", max_length=2000)
    owner: str = Field(default="", max_length=100)


@app.get("/api/compliance/{framework}")
def get_compliance(framework: str, owner_id: int | None = None, user: dict = Depends(current_user),
                   conn: sqlite3.Connection = Depends(db)):
    """Readiness SELF-ASSESSMENT checklist (not a certification or audit)."""
    return compliance.checklist(conn, user, framework, owner_id)


@app.put("/api/compliance/{framework}/{control_id}")
def put_control(framework: str, control_id: str, body: ControlIn, request: Request, owner_id: int | None = None,
                user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return compliance.update_control(conn, user, framework, control_id, status=body.status,
                                     evidence_note=body.evidence_note, owner=body.owner, owner_id=owner_id,
                                     ip=client_ip(request))


@app.get("/api/compliance/{framework}/export.csv", response_class=PlainTextResponse)
def compliance_csv(framework: str, owner_id: int | None = None, user: dict = Depends(current_user),
                   conn: sqlite3.Connection = Depends(db)):
    return PlainTextResponse(compliance.export_csv(conn, user, framework, owner_id), media_type="text/csv")


class CloudAssessmentIn(BaseModel):
    provider: str = Field(default="", max_length=40)
    answers: dict[str, Literal["yes", "no", "unsure", "na"]]


class StorageCheckIn(BaseModel):
    url: str = Field(max_length=500)
    attested: bool = False


@app.get("/api/cloud/questions")
def cloud_questions():
    return {"questions": [{"id": q[0], "area": q[1], "question": q[2], "severity": q[3]} for q in cloud.QUESTIONS],
            "answers": list(cloud.ANSWERS), "coming_soon": cloud.COMING_SOON}


@app.get("/api/cloud/assessment")
def get_cloud(owner_id: int | None = None, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return {"latest": cloud.latest_assessment(conn, user, owner_id),
            "history": cloud.assessment_history(conn, user, owner_id)}


@app.post("/api/cloud/assessment", status_code=201)
def post_cloud(body: CloudAssessmentIn, request: Request, owner_id: int | None = None,
               user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return cloud.save_assessment(conn, user, body.answers, provider=body.provider, owner_id=owner_id,
                                 ip=client_ip(request))


@app.post("/api/cloud/storage-check", status_code=201)
def storage_check(body: StorageCheckIn, request: Request, user: dict = Depends(current_user),
                  conn: sqlite3.Connection = Depends(db)):
    """One anonymous GET to a PUBLIC storage URL you own, through the SSRF-safe fetcher. No credentials."""
    return cloud.check_storage_url(conn, user, body.url, attested=body.attested, ip=client_ip(request))


@app.get("/api/cloud/storage-checks")
def storage_checks(owner_id: int | None = None, user: dict = Depends(current_user),
                   conn: sqlite3.Connection = Depends(db)):
    return cloud.list_storage_checks(conn, user, owner_id)


class IncidentIn(BaseModel):
    title: str = Field(max_length=200)
    severity: Literal["low", "medium", "high", "critical"]
    description: str = Field(default="", max_length=4000)
    playbook: str = "other"
    assignee: str = Field(default="", max_length=100)
    website_id: int | None = None
    owner_user_id: int | None = None


class IncidentUpdateIn(BaseModel):
    status: Literal["open", "investigating", "contained", "resolved", "closed"] | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None
    assignee: str | None = Field(default=None, max_length=100)
    note: str | None = Field(default=None, max_length=2000)


@app.get("/api/incidents")
def get_incidents(status: str | None = None, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return {"summary": incidents.summary(conn, user), "incidents": incidents.list_incidents(conn, user, status)}


@app.get("/api/incidents/playbooks")
def get_playbooks():
    return {"note": incidents.GUIDANCE_NOTE, "playbooks": incidents.PLAYBOOKS}


@app.post("/api/incidents", status_code=201)
def post_incident(body: IncidentIn, request: Request, user: dict = Depends(current_user),
                  conn: sqlite3.Connection = Depends(db)):
    return incidents.create(conn, user, body.title, severity=body.severity, description=body.description,
                            playbook=body.playbook, assignee=body.assignee, website_id=body.website_id,
                            owner_user_id=body.owner_user_id, ip=client_ip(request))


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: int, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return incidents.get(conn, user, incident_id)


@app.patch("/api/incidents/{incident_id}")
def patch_incident(incident_id: int, body: IncidentUpdateIn, request: Request, user: dict = Depends(current_user),
                   conn: sqlite3.Connection = Depends(db)):
    return incidents.update(conn, user, incident_id, status=body.status, severity=body.severity,
                            assignee=body.assignee, note=body.note, ip=client_ip(request))


@app.get("/api/analytics/overview")
def analytics_overview(owner_id: int | None = None, user: dict = Depends(current_user),
                       conn: sqlite3.Connection = Depends(db)):
    return analytics.overview(conn, user, owner_id)


@app.get("/api/analytics/trends")
def analytics_trends(period: Literal["week", "month"] = "month", n: int = 6, owner_id: int | None = None,
                     user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return analytics.trends(conn, user, owner_id, period, n)


@app.get("/api/analytics/score-history")
def analytics_history(website_id: int | None = None, owner_id: int | None = None, user: dict = Depends(current_user),
                      conn: sqlite3.Connection = Depends(db)):
    return analytics.score_history(conn, user, owner_id, website_id)


@app.get("/api/admin/analytics/customers")
def admin_customer_scores(user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    return analytics.customer_scores(conn, user)


@app.get("/api/admin/analytics/customers/{customer_id}/history")
def admin_customer_history(customer_id: int, period: Literal["week", "month"] = "month", n: int = 6,
                           user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    return analytics.customer_score_history(conn, user, customer_id, period, n)


@app.get("/api/reports/export/{dataset}.csv", response_class=PlainTextResponse)
def export_dataset(dataset: str, owner_id: int | None = None, user: dict = Depends(current_user),
                   conn: sqlite3.Connection = Depends(db)):
    if dataset == "customer_scores" and user["role"] != "admin":
        raise HTTPException(403, "Admins only.")
    return PlainTextResponse(analytics.export_csv(conn, user, dataset, owner_id), media_type="text/csv")


class GenerateIn(BaseModel):
    kind: Literal["executive", "technical"] = "executive"
    format: Literal["pdf", "csv"] = "pdf"
    dataset: str = "vulnerabilities"
    owner_id: int | None = None


@app.post("/api/reports/generate", status_code=201)
def generate_report(body: GenerateIn, request: Request, user: dict = Depends(current_user),
                    conn: sqlite3.Connection = Depends(db)):
    if body.dataset == "customer_scores" and user["role"] != "admin":
        raise HTTPException(403, "Admins only.")
    return analytics.generate(conn, user, body.kind, body.format, owner_id=body.owner_id, dataset=body.dataset,
                              ip=client_ip(request))


@app.get("/api/reports/generated")
def list_generated(owner_id: int | None = None, user: dict = Depends(current_user),
                   conn: sqlite3.Connection = Depends(db)):
    return analytics.list_generated(conn, user, owner_id)


@app.get("/api/reports/generated/{report_id}/download")
def download_generated(report_id: int, user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    r = analytics.get_generated(conn, user, report_id)
    mime = "application/pdf" if r["format"] == "pdf" else "text/csv"
    return Response(content=bytes(r["content"]), media_type=mime,
                    headers={"Content-Disposition": f'attachment; filename="{analytics.filename(r)}"'})


class ReportScheduleIn(BaseModel):
    kind: Literal["executive", "technical"] = "executive"
    frequency: Literal["weekly", "monthly"] = "monthly"
    recipient_email: str | None = Field(default=None, max_length=200)
    owner_id: int | None = None


class ActiveIn(BaseModel):
    active: bool


@app.get("/api/report-schedules")
def get_report_schedules(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return report_sched.list_schedules(conn, user)


@app.post("/api/report-schedules", status_code=201)
def post_report_schedule(body: ReportScheduleIn, request: Request, user: dict = Depends(current_user),
                         conn: sqlite3.Connection = Depends(db)):
    return report_sched.create_schedule(conn, user, kind=body.kind, frequency=body.frequency,
                                        recipient_email=body.recipient_email, owner_id=body.owner_id,
                                        ip=client_ip(request))


@app.put("/api/report-schedules/{schedule_id}/active")
def put_schedule_active(schedule_id: int, body: ActiveIn, request: Request, user: dict = Depends(current_user),
                        conn: sqlite3.Connection = Depends(db)):
    return report_sched.set_active(conn, user, schedule_id, body.active, ip=client_ip(request))


@app.post("/api/report-schedules/{schedule_id}/run")
def run_schedule_now(schedule_id: int, request: Request, user: dict = Depends(current_user),
                     conn: sqlite3.Connection = Depends(db)):
    """Build the report now; delivery is proposed for approval (never sent automatically)."""
    return report_sched.run_now(conn, user, schedule_id, ip=client_ip(request))


@app.delete("/api/report-schedules/{schedule_id}")
def delete_report_schedule(schedule_id: int, request: Request, user: dict = Depends(current_user),
                           conn: sqlite3.Connection = Depends(db)):
    report_sched.delete_schedule(conn, user, schedule_id, ip=client_ip(request))
    return {"deleted": schedule_id}


@app.get("/api/outbox")
def get_outbox(user: dict = Depends(current_user), conn: sqlite3.Connection = Depends(db)):
    return {"mode": outbox.mode_label(), "real_sending_enabled": outbox.sending_enabled(),
            "items": outbox.list_outbox(conn, user)}


@app.post("/api/admin/run-due-reports")
def run_due_reports(user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    out = report_sched.run_due_reports(conn)
    audit.log(conn, "report_schedule.run_due", user=user, details={"runs": len(out)})
    return {"runs": out}


@app.post("/api/admin/run-daily-automation")
def run_daily_automation(user: dict = Depends(admin_user), conn: sqlite3.Connection = Depends(db)):
    """Renewal / trial-ending reminder drafts (pending approval). Runs at most once per 24 h."""
    return report_sched.run_daily_automation(conn)
