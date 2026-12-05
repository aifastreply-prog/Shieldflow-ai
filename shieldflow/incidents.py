"""Incident Management (Phase 5).

* Create, assign and track incidents: severity, status, assignee and a timeline of every change.
* An agent may SUGGEST an incident when a scan finds a critical problem. That suggestion is only an
  approval request ('open_incident'); the incident is created only after a person approves it.
* Playbooks are plain-language GUIDANCE ONLY. ShieldFlow never takes containment or remediation actions
  by itself (no blocking, no deleting, no password resets, no messages sent).
"""
from __future__ import annotations

import csv
import io
import sqlite3
from datetime import datetime

from . import audit
from .db import rows, utcnow

SEVERITIES = ["low", "medium", "high", "critical"]
STATUSES = ["open", "investigating", "contained", "resolved", "closed"]
OPEN_STATUSES = ("open", "investigating", "contained")
GUIDANCE_NOTE = ("Guidance only - ShieldFlow takes no automatic action. You (or your IT provider) decide and do each step. "
                 "Not legal advice.")

PLAYBOOKS: dict[str, dict] = {
    "website_security": {
        "name": "Website security problem (e.g. expired certificate, HTTPS down)",
        "steps": ["Confirm the problem: open the site on a phone and a computer; note the time.",
                  "Assign one owner and record what you see in the timeline.",
                  "Contact your web host / developer with the ShieldFlow finding and recommendation.",
                  "After the fix, run a new passive scan in ShieldFlow to confirm it is gone.",
                  "Write down what caused it and how to stop it happening again (e.g. auto-renew certificates)."]},
    "data_breach": {
        "name": "Suspected data breach (personal information exposed)",
        "steps": ["Do not delete evidence. Record what happened, when, and what data may be involved.",
                  "Limit further exposure (e.g. make a public bucket private, change a leaked password) - you do this, not ShieldFlow.",
                  "Assess whether there is a 'real risk of significant harm' to the people affected.",
                  "Canada (PIPEDA): if there is a real risk of significant harm, report to the Office of the Privacy "
                  "Commissioner and notify affected people as soon as feasible. Keep a record of every breach for 24 months.",
                  "Get professional advice (lawyer / breach coach / insurer) before public statements.",
                  "Review and improve controls; update the risk register."]},
    "account_compromise": {
        "name": "Compromised account / phishing",
        "steps": ["Have the account owner change the password from a clean device and turn on MFA.",
                  "Sign the account out of all sessions and review recent activity (logins, forwarding rules).",
                  "Warn colleagues if phishing emails were sent from the account.",
                  "Check whether other accounts reused the same password.",
                  "Record the timeline and lessons learned."]},
    "ransomware": {
        "name": "Ransomware / malware",
        "steps": ["Disconnect affected devices from the network (unplug / turn off Wi-Fi). Do not wipe them yet.",
                  "Call your IT provider or an incident response firm; contact your cyber insurer if you have one.",
                  "Identify which backups are clean before restoring.",
                  "Report to the Canadian Centre for Cyber Security and local police if appropriate.",
                  "Restore from clean backups, then change passwords and patch."]},
    "email_spoofing": {
        "name": "Email spoofing of your domain",
        "steps": ["Collect examples (full headers) of the spoofed emails.",
                  "Check SPF and DMARC in ShieldFlow's Email Security page and follow its recommendations.",
                  "Move DMARC towards p=quarantine or p=reject once legitimate senders pass.",
                  "Tell customers how to recognise real emails from you."]},
    "outage": {
        "name": "Website outage / denial of service",
        "steps": ["Confirm from two networks that the site is down; note the time.",
                  "Check your hosting provider's status page and open a support ticket.",
                  "Post a short status update for customers if the outage is long.",
                  "Afterwards review monitoring, capacity and DDoS protection options."]},
    "lost_device": {
        "name": "Lost or stolen device",
        "steps": ["Record which device, who used it and what data/accounts were on it.",
                  "Use the device maker's 'find / lock / erase' feature - the owner decides whether to erase.",
                  "Change passwords for accounts that were signed in on the device.",
                  "Consider whether personal information was exposed (see the data breach playbook)."]},
    "other": {"name": "Other security incident",
              "steps": ["Record what happened and when.", "Assign an owner.",
                        "Decide containment steps with your IT provider.", "Resolve, then record lessons learned."]},
}
CHECK_PLAYBOOK = {"tls_cert": "website_security", "https": "website_security", "http_redirect": "website_security",
                  "tls_version": "website_security", "uptime": "outage", "spf": "email_spoofing", "dmarc": "email_spoofing"}


class IncidentError(Exception):
    pass


def _actor(user: dict | None) -> str:
    return user["email"] if user else "system"


def _event(conn, incident_id, user, kind, from_v=None, to_v=None, note=None):
    conn.execute("INSERT INTO incident_events(incident_id, ts, actor, kind, from_value, to_value, note) VALUES (?,?,?,?,?,?,?)",
                 (incident_id, utcnow(), _actor(user), kind, from_v, to_v, (note or "")[:2000] or None))


def _get_row(conn, user, incident_id) -> sqlite3.Row:
    r = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not r or (user["role"] != "admin" and r["user_id"] != user["id"]):
        raise IncidentError("Incident not found.")
    return r


def create(conn: sqlite3.Connection, user: dict, title: str, *, severity: str, description: str = "",
           category: str = "", playbook: str = "other", assignee: str = "", website_id: int | None = None,
           owner_user_id: int | None = None, source: str = "manual", finding_id: int | None = None,
           dedup_key: str | None = None, ip: str | None = None) -> dict:
    title = (title or "").strip()
    if not title:
        raise IncidentError("Please give the incident a title.")
    if severity not in SEVERITIES:
        raise IncidentError("Severity must be low, medium, high or critical.")
    if playbook not in PLAYBOOKS:
        raise IncidentError("Unknown playbook.")
    owner = owner_user_id or user["id"]
    if owner != user["id"] and user["role"] != "admin":
        raise IncidentError("Not allowed.")
    if not conn.execute("SELECT 1 FROM users WHERE id=?", (owner,)).fetchone():
        raise IncidentError("Customer not found.")
    if website_id is not None:
        w = conn.execute("SELECT user_id FROM websites WHERE id=?", (website_id,)).fetchone()
        if not w or w["user_id"] != owner:
            raise IncidentError("Website not found.")
    if dedup_key and conn.execute("SELECT 1 FROM incidents WHERE user_id=? AND dedup_key=? AND status IN (?,?,?)",
                                  (owner, dedup_key, *OPEN_STATUSES)).fetchone():
        raise IncidentError("An open incident for this problem already exists.")
    now = utcnow()
    cur = conn.execute(
        "INSERT INTO incidents(user_id, website_id, title, description, severity, status, category, playbook, assignee, "
        "source, finding_id, dedup_key, created_by, created_at, updated_at) VALUES (?,?,?,?,?, 'open', ?,?,?,?,?,?,?,?,?)",
        (owner, website_id, title[:200], (description or "")[:4000], severity, (category or "")[:60], playbook,
         (assignee or "")[:100], source, finding_id, dedup_key, user["id"], now, now))
    iid = cur.lastrowid
    _event(conn, iid, user, "created", None, "open",
           f"{'Approved agent suggestion' if source == 'suggested' else 'Created'}: severity {severity}")
    if assignee:
        _event(conn, iid, user, "assign", None, assignee)
    conn.commit()
    audit.log(conn, "incident.created", user=user, target=f"incident:{iid}",
              details={"severity": severity, "source": source, "owner_id": owner}, ip=ip)
    return get(conn, user, iid)


def update(conn: sqlite3.Connection, user: dict, incident_id: int, *, status: str | None = None,
           severity: str | None = None, assignee: str | None = None, note: str | None = None,
           ip: str | None = None) -> dict:
    r = _get_row(conn, user, incident_id)
    changes = {}
    now = utcnow()
    if status is not None and status != r["status"]:
        if status not in STATUSES:
            raise IncidentError("Unknown status.")
        if status == "closed" and r["status"] not in ("resolved",):
            raise IncidentError("Resolve the incident before closing it.")
        resolved_at = now if status == "resolved" else (r["resolved_at"] if status == "closed" else None)
        conn.execute("UPDATE incidents SET status=?, resolved_at=? WHERE id=?", (status, resolved_at, incident_id))
        _event(conn, incident_id, user, "status", r["status"], status, note if note else None)
        changes["status"] = status
    if severity is not None and severity != r["severity"]:
        if severity not in SEVERITIES:
            raise IncidentError("Unknown severity.")
        conn.execute("UPDATE incidents SET severity=? WHERE id=?", (severity, incident_id))
        _event(conn, incident_id, user, "severity", r["severity"], severity)
        changes["severity"] = severity
    if assignee is not None and assignee.strip() != (r["assignee"] or ""):
        conn.execute("UPDATE incidents SET assignee=? WHERE id=?", (assignee.strip()[:100], incident_id))
        _event(conn, incident_id, user, "assign", r["assignee"], assignee.strip()[:100])
        changes["assignee"] = assignee.strip()
    if note and "status" not in changes:
        _event(conn, incident_id, user, "note", None, None, note)
        changes["note"] = True
    if not changes:
        raise IncidentError("Nothing to change.")
    conn.execute("UPDATE incidents SET updated_at=? WHERE id=?", (now, incident_id))
    conn.commit()
    audit.log(conn, "incident.updated", user=user, target=f"incident:{incident_id}",
              details={k: v for k, v in changes.items() if k != "note"} | ({"note": True} if note else {}), ip=ip)
    return get(conn, user, incident_id)


def get(conn, user, incident_id: int) -> dict:
    r = dict(_get_row(conn, user, incident_id))
    r["timeline"] = rows(conn.execute("SELECT ts, actor, kind, from_value, to_value, note FROM incident_events "
                                      "WHERE incident_id=? ORDER BY id", (incident_id,)))
    r["playbook_steps"] = PLAYBOOKS.get(r["playbook"] or "other", PLAYBOOKS["other"])
    return r


def list_incidents(conn, user, status: str | None = None) -> list[dict]:
    sql = ("SELECT i.*, w.hostname, u.email AS customer_email FROM incidents i LEFT JOIN websites w ON w.id=i.website_id "
           "JOIN users u ON u.id=i.user_id WHERE 1=1")
    p: list = []
    if user["role"] != "admin":
        sql += " AND i.user_id=?"
        p.append(user["id"])
    if status == "active":
        sql += " AND i.status IN (?,?,?)"
        p += list(OPEN_STATUSES)
    elif status:
        sql += " AND i.status=?"
        p.append(status)
    sql += " ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, i.id DESC"
    return rows(conn.execute(sql, p))


def _hours(a: str, b: str) -> float:
    return (datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds() / 3600


def summary(conn, user) -> dict:
    items = list_incidents(conn, user)
    active = [i for i in items if i["status"] in OPEN_STATUSES]
    resolved = [i for i in items if i["resolved_at"]]
    mttr = round(sum(_hours(i["created_at"], i["resolved_at"]) for i in resolved) / len(resolved), 1) if resolved else None
    return {"total": len(items), "active": len(active),
            "active_by_severity": {s: sum(1 for i in active if i["severity"] == s) for s in SEVERITIES},
            "resolved": len(resolved), "mean_time_to_resolve_hours": mttr}


def export_csv(conn, user) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "customer", "website", "title", "severity", "status", "assignee", "source", "created_at",
                "resolved_at"])
    for i in list_incidents(conn, user):
        w.writerow([i["id"], i["customer_email"], i["hostname"] or "", i["title"], i["severity"], i["status"],
                    i["assignee"] or "", i["source"], i["created_at"], i["resolved_at"] or ""])
    return buf.getvalue()


def apply_approval(conn, approver: dict, approval_row, payload: dict) -> str:
    """Executor for an approved 'open_incident' suggestion."""
    try:
        inc = create(conn, approver, payload.get("title") or approval_row["description"][:150],
                     severity=payload.get("severity", "critical"),
                     description=payload.get("description", approval_row["description"]),
                     category=payload.get("category", "Technical"),
                     playbook=payload.get("playbook", "website_security"),
                     website_id=approval_row["website_id"], owner_user_id=approval_row["user_id"],
                     source="suggested", finding_id=approval_row["finding_id"], dedup_key=payload.get("dedup_key"))
    except IncidentError as exc:
        if "already exists" in str(exc):
            return "an open incident for this problem already exists (nothing new created)"
        raise
    return f"incident #{inc['id']} opened (status: open)"
