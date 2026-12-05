"""The controlled agent workflow for a website scan (Phase 3: seven agents + message bus).

  DATA COLLECTION -> ANALYSIS -> RISK DECISION -> HUMAN APPROVAL -> REPORT

Each run has a run record (workflow_runs), per-stage records (workflow_stages), every
agent-to-agent message (agent_messages), an agent activity log (agent_runs) and audit-log
entries. Nothing destructive or external ever happens automatically: anything that would
change something outside the app or contact someone becomes a *pending approval*, and only
a signed-in person can approve it (decide_approval below).
AI is optional. With no LLM key every agent uses rule-based logic, labelled as such.
"""
from __future__ import annotations

import json
import os
import sqlite3
from typing import Callable
from urllib.parse import urlsplit

from . import audit, llm as llm_mod, risk, vulns
from .agents import (STAGES, BusinessAutomationAgent, ReportingAgent, SecurityMonitoringAgent,
                     ThreatIntelligenceAgent, VulnerabilityTrackingAgent, WebsiteAnalysisAgent, WorkflowBus)
from .agents.roles import scan_context
from .config import Settings
from .db import rows, utcnow
from .ratelimit import check_scan_allowed
from .reports import render_html
from .scanner import CertInfo, SafeFetcher, get_certificate
from .url_safety import ValidatedURL
from .websites import WebsiteError, get_website

APPROVAL_SEVERITIES = ("critical", "high", "medium")
_DEFAULT = object()


class WorkflowError(Exception):
    pass


def threat_intel_enabled() -> bool:
    return os.environ.get("THREAT_INTEL_ENABLED", "1").strip().lower() not in ("0", "false", "no", "off")


def run_scan(conn: sqlite3.Connection, user: dict, website_id: int, settings: Settings, *,
             fetcher: SafeFetcher | None = None,
             cert_getter: Callable[[ValidatedURL], CertInfo] = get_certificate,
             ip: str | None = None, llm=_DEFAULT, kev_fetch: Callable[[], dict] | None = None,
             trigger: str = "manual") -> dict:
    """Run the full agent workflow for one website and return the scan record."""
    site = get_website(conn, user, website_id)   # raises if not the owner
    if not site["attested"]:
        raise WebsiteError("Ownership/permission must be confirmed before scanning.")
    from .plans import check as plan_check
    plan_check(conn, user, "scan", owner_id=site["user_id"])
    check_scan_allowed(conn, site["user_id"] if user["role"] == "admin" else user["id"], website_id,
                       scans_per_window=settings.scans_per_window,
                       window_minutes=settings.scan_window_minutes,
                       site_cooldown_seconds=settings.site_cooldown_seconds)
    fetcher = fetcher or SafeFetcher(user_agent=settings.scanner_user_agent)
    llm = llm_mod.get_llm() if llm is _DEFAULT else llm
    owner_id = site["user_id"]
    owner = dict(conn.execute("SELECT * FROM users WHERE id=?", (owner_id,)).fetchone())

    bus = WorkflowBus(conn, actor=user, owner_id=owner_id, website_id=website_id, trigger=trigger,
                      ai_mode=llm_mod.mode_label(llm), ip=ip)
    bus.start()
    cur = conn.execute(
        "INSERT INTO scans(website_id, user_id, requested_by, status, started_at) VALUES (?,?,?, 'running', ?)",
        (website_id, owner_id, user["id"], utcnow()))
    scan_id = cur.lastrowid
    conn.execute("UPDATE websites SET last_scan_at=? WHERE id=?", (utcnow(), website_id))
    conn.commit()
    bus.attach_scan(scan_id)
    audit.log(conn, "scan.start", user=user, target=f"website:{website_id}",
              details={"scan_id": scan_id, "run_id": bus.run_id, "url": site["url"]}, ip=ip)

    web, vt, ti = WebsiteAnalysisAgent(), VulnerabilityTrackingAgent(), ThreatIntelligenceAgent()
    sm, ba, rep = SecurityMonitoringAgent(), BusinessAutomationAgent(), ReportingAgent()
    try:
        # ---- 1. DATA COLLECTION ----
        bus.enter(STAGES[0], [web.name])
        parts = urlsplit(site["url"])
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        https_res, http_res, cert, title = web.collect(bus, site, fetcher, cert_getter, path)
        bus.stage_summary("1 public page fetched over HTTPS and HTTP; TLS certificate read.")

        # ---- 2. ANALYSIS ----
        bus.enter(STAGES[1], [vt.name, ti.name])
        findings = vt.analyze(bus, https_res, http_res, cert, website_id)
        threat = ti.lookup(bus, findings, website_id, kev_fetch=kev_fetch, enabled=threat_intel_enabled())
        issues = [f for f in findings if not f.passed]
        bus.stage_summary(f"{len(findings)} checks, {len(issues)} issue(s); threat feed: {threat['feed']}, "
                          f"{len(threat['matches'])} KEV match(es).")

        # ---- 3. RISK DECISION ----
        bus.enter(STAGES[2], [sm.name])
        page = https_res if https_res.response else http_res
        decision = sm.decide(bus, findings, page, threat)
        bus.stage_summary(f"Score {decision['score']}/100, risk {decision['risk_level']}.")

        # ---- 4. HUMAN APPROVAL (the only stage where proposals are accepted) ----
        bus.enter(STAGES[3], [sm.name, ba.name])
        scan_row = dict(conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone())
        finding_dicts = rows(conn.execute("SELECT * FROM findings WHERE scan_id=?", (scan_id,)))
        context = scan_context(site, scan_row, finding_dicts, threat, title)
        plans, risks_ = sm.propose(bus, website_id)
        incidents_ = sm.propose_incidents(bus, website_id, site["hostname"])
        ba_out = ba.propose(bus, decision, site, llm, context)
        bus.stage_summary(f"{len(bus.proposals)} item(s) queued for a human: {plans} fix plan(s), {risks_} risk "
                          f"suggestion(s), {incidents_} incident suggestion(s), {ba_out['count']} follow-up(s). "
                          "Nothing executed automatically.")

        # ---- 5. REPORT ----
        bus.enter(STAGES[4], [rep.name])
        conn.execute("UPDATE scans SET status='completed', finished_at=? WHERE id=?", (utcnow(), scan_id))
        conn.commit()
        scan_row = dict(conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone())
        summary = rep.summarize(bus, scan_row, finding_dicts, threat, llm, context,
                                [owner.get("email"), owner.get("full_name"), owner.get("company")])
        html = render_html(scan_row, site, finding_dicts, summary=summary, threat=threat)
        conn.execute("INSERT INTO reports(scan_id, user_id, format, content, created_at) VALUES (?,?,?,?,?)",
                     (scan_id, owner_id, "html", html, utcnow()))
        conn.commit()
        bus.activity(rep, "done", f"HTML report with executive summary generated ({summary['mode']}).")
        bus.stage_summary(f"Report ready. Summary: {summary['mode']}.")
        bus.finish()
        audit.log(conn, "scan.complete", user=user, target=f"scan:{scan_id}",
                  details={"score": decision["score"], "risk": decision["risk_level"], "issues": len(issues),
                           "run_id": bus.run_id}, ip=ip)
    except Exception as exc:  # record failures instead of crashing the dashboard
        conn.execute("UPDATE scans SET status='failed', error=?, finished_at=? WHERE id=?",
                     (str(exc)[:500], utcnow(), scan_id))
        conn.commit()
        bus.fail(str(exc))
        conn.execute("INSERT INTO agent_runs(scan_id, user_id, agent, stage, status, summary, created_at, run_id) "
                     "VALUES (?,?,?,?,?,?,?,?)", (scan_id, owner_id, "Security Monitoring Agent", "ERROR", "failed",
                                                  str(exc)[:300], utcnow(), bus.run_id))
        conn.commit()
        audit.log(conn, "scan.failed", user=user, target=f"scan:{scan_id}", details=str(exc)[:300], ip=ip)
    return dict(conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone())


# ---------------- read helpers with access control ----------------

def _owner_filter(user: dict) -> tuple[str, tuple]:
    return ("", ()) if user["role"] == "admin" else (" AND s.user_id = ?", (user["id"],))


def list_scans(conn, user, website_id: int | None = None, limit: int = 100) -> list[dict]:
    where, params = _owner_filter(user)
    if website_id is not None:
        where += " AND s.website_id = ?"
        params += (website_id,)
    return rows(conn.execute(
        "SELECT s.*, w.url, w.hostname FROM scans s JOIN websites w ON w.id = s.website_id "
        f"WHERE 1=1{where} ORDER BY s.id DESC LIMIT ?", params + (limit,)))


def get_scan(conn, user, scan_id: int) -> dict:
    row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row or (user["role"] != "admin" and row["user_id"] != user["id"]):
        raise WorkflowError("Scan not found.")
    return dict(row)


def list_findings(conn, user, scan_id: int) -> list[dict]:
    get_scan(conn, user, scan_id)
    return rows(conn.execute(
        "SELECT * FROM findings WHERE scan_id=? ORDER BY passed, CASE severity WHEN 'critical' THEN 0 "
        "WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id", (scan_id,)))


def list_open_findings(conn, user, limit: int = 200) -> list[dict]:
    where, params = _owner_filter(user)
    where = where.replace("s.user_id", "f.user_id")
    return rows(conn.execute(
        "SELECT f.*, w.hostname FROM findings f JOIN websites w ON w.id=f.website_id "
        "WHERE f.passed=0 AND f.scan_id IN (SELECT MAX(id) FROM scans GROUP BY website_id)"
        f"{where} ORDER BY f.id DESC LIMIT ?", params + (limit,)))


def get_report(conn, user, scan_id: int) -> str:
    get_scan(conn, user, scan_id)
    row = conn.execute("SELECT content FROM reports WHERE scan_id=? ORDER BY id DESC LIMIT 1", (scan_id,)).fetchone()
    if not row:
        raise WorkflowError("No report for this scan.")
    return row["content"]


def list_agent_runs(conn, user, limit: int = 50) -> list[dict]:
    if user["role"] == "admin":
        return rows(conn.execute("SELECT * FROM agent_runs ORDER BY id DESC LIMIT ?", (limit,)))
    return rows(conn.execute("SELECT * FROM agent_runs WHERE user_id=? ORDER BY id DESC LIMIT ?",
                             (user["id"], limit)))


def list_approvals(conn, user, status: str | None = "pending") -> list[dict]:
    sql = ("SELECT a.*, w.hostname, u.email AS owner_email FROM approvals a "
           "LEFT JOIN websites w ON w.id=a.website_id JOIN users u ON u.id=a.user_id WHERE 1=1")
    params: tuple = ()
    if user["role"] != "admin":
        sql += " AND a.user_id = ?"
        params += (user["id"],)
    if status:
        sql += " AND a.status = ?"
        params += (status,)
    return rows(conn.execute(sql + " ORDER BY a.id DESC", params))


def decide_approval(conn, user, approval_id: int, decision: str, note: str = "", ip: str | None = None) -> dict:
    """Approve or reject. Approving only records the decision and marks the finding
    as 'remediation approved' - Phase 1 never changes a website by itself."""
    if decision not in ("approved", "rejected"):
        raise WorkflowError("Decision must be 'approved' or 'rejected'.")
    row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
    if not row or (user["role"] != "admin" and row["user_id"] != user["id"]):
        raise WorkflowError("Approval not found.")
    from .accounts import ADMIN_ONLY_APPROVALS
    if row["action_type"] in ADMIN_ONLY_APPROVALS and user["role"] != "admin":
        raise WorkflowError("Only an admin can decide this request.")
    if row["status"] != "pending":
        raise WorkflowError("This item was already decided.")
    conn.execute("UPDATE approvals SET status=?, decided_by=?, decided_at=?, decision_note=? WHERE id=?",
                 (decision, user["id"], utcnow(), note[:500], approval_id))
    if row["finding_id"]:
        conn.execute("UPDATE findings SET status=? WHERE id=?",
                     ("remediation_approved" if decision == "approved" else "risk_accepted", row["finding_id"]))
    conn.commit()
    if row["finding_id"]:
        vulns.apply_approval(conn, user, row["finding_id"], decision)
    result = None
    if decision == "approved":
        try:
            result = _execute_approved(conn, user, row, ip)
        except Exception as exc:   # nothing applied -> put the item back in the queue
            conn.rollback()
            conn.execute("UPDATE approvals SET status='pending', decided_by=NULL, decided_at=NULL WHERE id=?",
                         (approval_id,))
            conn.commit()
            raise WorkflowError(f"Could not apply this approval: {exc}")
    if row["run_id"]:
        left = conn.execute("SELECT COUNT(*) FROM approvals WHERE run_id=? AND status='pending'",
                            (row["run_id"],)).fetchone()[0]
        if not left:
            conn.execute("UPDATE workflow_runs SET status='completed' WHERE id=? AND status='awaiting_approval'",
                         (row["run_id"],))
            conn.commit()
    audit.log(conn, f"approval.{decision}", user=user, target=f"approval:{approval_id}",
              details={"note": note[:200], "action_type": row["action_type"], "result": result}, ip=ip)
    return dict(conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone())


def _execute_approved(conn, user, row, ip) -> str:
    """Runs ONLY after a person approves. Every action here is internal to the app.
    Nothing is ever sent to anyone: email drafts are just shown for the person to copy."""
    kind = row["action_type"]
    if kind == "add_risk":
        risk.apply_approval(conn, user, row)   # only now is the risk added to the register
        return "risk added"
    if kind == "enable_schedule":
        from .websites import set_schedule
        payload = json.loads(row["payload"] or "{}")
        sched = payload.get("schedule") if payload.get("schedule") in ("daily", "weekly") else "weekly"
        try:
            set_schedule(conn, user, row["website_id"], sched, ip=ip)
            return f"schedule set to {sched}"
        except WebsiteError as exc:
            return f"not applied: {exc}"
    if kind == "plan_change":
        from .accounts import apply_plan_change_approval
        return apply_plan_change_approval(conn, user, row)
    if kind == "refund_request":
        from .billing import apply_refund_approval
        return apply_refund_approval(conn, user, json.loads(row["payload"] or "{}"))
    if kind == "account_deletion":
        from .accounts import apply_deletion_approval
        return apply_deletion_approval(conn, user, row)
    if kind == "open_incident":
        from .incidents import apply_approval as open_incident
        return open_incident(conn, user, row, json.loads(row["payload"] or "{}"))
    if kind in ("email_draft", "deliver_report"):
        from .outbox import deliver_approved
        return deliver_approved(conn, user, row)
    if kind == "follow_up_task":
        return "added to your follow-up tasks"
    return "recorded (no automatic change)"


def list_runs(conn, user, limit: int = 30) -> list[dict]:
    sql = ("SELECT r.*, w.hostname, (SELECT COUNT(*) FROM approvals a WHERE a.run_id=r.id AND a.status='pending') "
           "AS pending FROM workflow_runs r LEFT JOIN websites w ON w.id=r.website_id")
    if user["role"] == "admin":
        return rows(conn.execute(sql + " ORDER BY r.id DESC LIMIT ?", (limit,)))
    return rows(conn.execute(sql + " WHERE r.user_id=? ORDER BY r.id DESC LIMIT ?", (user["id"], limit)))


def get_run(conn, user, run_id: int) -> dict:
    row = conn.execute("SELECT * FROM workflow_runs WHERE id=?", (run_id,)).fetchone()
    if not row or (user["role"] != "admin" and row["user_id"] != user["id"]):
        raise WorkflowError("Run not found.")
    out = dict(row)
    out["stages"] = rows(conn.execute("SELECT * FROM workflow_stages WHERE run_id=? ORDER BY seq", (run_id,)))
    out["messages"] = rows(conn.execute("SELECT * FROM agent_messages WHERE run_id=? ORDER BY id", (run_id,)))
    out["activity"] = rows(conn.execute("SELECT * FROM agent_runs WHERE run_id=? ORDER BY id", (run_id,)))
    out["approvals"] = rows(conn.execute("SELECT * FROM approvals WHERE run_id=? ORDER BY id", (run_id,)))
    return out


def get_summary(conn, user, scan_id: int) -> dict | None:
    get_scan(conn, user, scan_id)
    row = conn.execute("SELECT * FROM report_summaries WHERE scan_id=? ORDER BY id DESC LIMIT 1", (scan_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["top_actions"] = json.loads(d["top_actions"] or "[]")
    return d


def list_threat_matches(conn, user, limit: int = 200) -> list[dict]:
    """Matches from each website's latest workflow run (customer sees only their own)."""
    sql = ("SELECT t.*, w.hostname FROM threat_matches t JOIN websites w ON w.id=t.website_id "
           "WHERE t.run_id IN (SELECT MAX(run_id) FROM threat_matches GROUP BY website_id)")
    params: tuple = ()
    if user["role"] != "admin":
        sql += " AND t.user_id=?"
        params = (user["id"],)
    return rows(conn.execute(sql + " ORDER BY t.id DESC LIMIT ?", params + (limit,)))


def list_tasks(conn, user) -> list[dict]:
    """Approved follow-up tasks and email drafts (drafts are for the person to send themselves)."""
    sql = ("SELECT a.*, w.hostname FROM approvals a LEFT JOIN websites w ON w.id=a.website_id "
           "WHERE a.status='approved' AND a.action_type IN ('follow_up_task','email_draft')")
    params: tuple = ()
    if user["role"] != "admin":
        sql += " AND a.user_id=?"
        params = (user["id"],)
    return rows(conn.execute(sql + " ORDER BY a.id DESC LIMIT 100", params))


def agents_status(conn, user) -> list[dict]:
    """Each agent's description plus its latest activity (scoped to the user unless admin)."""
    from .agents import describe_all
    out = []
    for a in describe_all():
        if user["role"] == "admin":
            last = conn.execute("SELECT * FROM agent_runs WHERE agent=? ORDER BY id DESC LIMIT 1", (a["name"],)).fetchone()
            n = conn.execute("SELECT COUNT(*) FROM agent_runs WHERE agent=?", (a["name"],)).fetchone()[0]
        else:
            last = conn.execute("SELECT * FROM agent_runs WHERE agent=? AND user_id=? ORDER BY id DESC LIMIT 1",
                                (a["name"], user["id"])).fetchone()
            n = conn.execute("SELECT COUNT(*) FROM agent_runs WHERE agent=? AND user_id=?",
                             (a["name"], user["id"])).fetchone()[0]
        if a["name"] == "Customer Support Agent":
            q = "SELECT created_at FROM chat_messages WHERE role='assistant'" + ("" if user["role"] == "admin" else " AND user_id=?")
            row = conn.execute(q + " ORDER BY id DESC LIMIT 1", () if user["role"] == "admin" else (user["id"],)).fetchone()
            cnt = conn.execute("SELECT COUNT(*) FROM chat_messages WHERE role='assistant'" +
                               ("" if user["role"] == "admin" else " AND user_id=?"),
                               () if user["role"] == "admin" else (user["id"],)).fetchone()[0]
            a.update(status="ready", last_activity=row["created_at"] if row else None,
                     last_summary=f"{cnt} answer(s) given", activity_count=cnt)
        else:
            a.update(status=(last["status"] if last else "idle"), last_activity=last["created_at"] if last else None,
                     last_summary=last["summary"] if last else "No activity yet.", activity_count=n)
        out.append(a)
    return out
