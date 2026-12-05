"""Vulnerability Management: findings become tracked records.

Life cycle:  open -> in_progress -> fixed -> verified
                \\-> accepted_risk (a person decided to live with it)
* 'verified' is set ONLY by a later scan that no longer sees the problem.
* If a fixed/verified problem shows up again, the record is re-opened.
* Due dates follow severity: critical 3 days, high 14, medium 30, low 90.
"""
from __future__ import annotations

import sqlite3
from datetime import date, datetime, timedelta, timezone

from . import audit
from .db import rows, utcnow

STATUSES = ["open", "in_progress", "accepted_risk", "fixed", "verified"]
MANUAL_STATUSES = ["open", "in_progress", "accepted_risk", "fixed"]   # 'verified' only by re-scan
DUE_DAYS = {"critical": 3, "high": 14, "medium": 30, "low": 90}
TRACKED_SEVERITIES = tuple(DUE_DAYS)


class VulnError(Exception):
    pass


def _history(conn, vuln_id, actor, from_s, to_s, note, user_id=None):
    conn.execute("INSERT INTO vuln_history(vuln_id, ts, actor_user_id, actor, from_status, to_status, note) "
                 "VALUES (?,?,?,?,?,?,?)", (vuln_id, utcnow(), user_id, actor, from_s, to_s, note))


def due_date_for(severity: str, start: date | None = None) -> str:
    start = start or datetime.now(timezone.utc).date()
    return (start + timedelta(days=DUE_DAYS.get(severity, 90))).isoformat()


def sync(conn: sqlite3.Connection, owner_id: int, website_id: int, source: str, findings: list[dict], *,
         evaluated: bool, rescan_label: str) -> dict:
    """Update vulnerability records from one scan/check.

    findings: dicts with check_id, title, severity, passed, recommendation.
    evaluated: False if the scan could not really look (site down / DNS failure):
               then nothing is marked verified.
    """
    now = utcnow()
    failed = {f["check_id"]: f for f in findings if not f["passed"] and f["severity"] in TRACKED_SEVERITIES}
    passed = {f["check_id"] for f in findings if f["passed"]}
    stats = {"created": 0, "reopened": 0, "verified": 0}
    for cid, f in failed.items():
        row = conn.execute("SELECT * FROM vulnerabilities WHERE website_id=? AND source=? AND check_id=?",
                           (website_id, source, cid)).fetchone()
        if not row:
            cur = conn.execute(
                "INSERT INTO vulnerabilities(user_id, website_id, source, check_id, title, severity, recommendation, "
                "status, due_date, first_seen_at, last_seen_at, updated_at) VALUES (?,?,?,?,?,?,?, 'open', ?,?,?,?)",
                (owner_id, website_id, source, cid, f["title"], f["severity"], f.get("recommendation"),
                 due_date_for(f["severity"]), now, now, now))
            _history(conn, cur.lastrowid, "system", None, "open", f"Found by {rescan_label}")
            stats["created"] += 1
            continue
        new_status = row["status"]
        if row["status"] in ("fixed", "verified"):
            new_status = "open"
            _history(conn, row["id"], "system", row["status"], "open", f"Detected again by {rescan_label}")
            stats["reopened"] += 1
        conn.execute("UPDATE vulnerabilities SET title=?, severity=?, recommendation=?, status=?, last_seen_at=?, "
                     "updated_at=?, due_date=CASE WHEN ?='open' AND status IN ('fixed','verified') THEN ? ELSE due_date END "
                     "WHERE id=?",
                     (f["title"], f["severity"], f.get("recommendation"), new_status, now, now, new_status,
                      due_date_for(f["severity"]), row["id"]))
    if evaluated:
        existing = conn.execute("SELECT * FROM vulnerabilities WHERE website_id=? AND source=? AND status != 'verified'",
                                (website_id, source)).fetchall()
        for row in existing:
            cid = row["check_id"]
            if cid in failed:
                continue
            cookies_checked = any(x == "cookies" or x.startswith("cookie:") for x in (f["check_id"] for f in findings))
            gone = (cid in passed or source == "email"
                    or (cid.startswith("cookie:") and cookies_checked))
            if gone:
                conn.execute("UPDATE vulnerabilities SET status='verified', verified_at=?, updated_at=?, "
                             "fixed_at=COALESCE(fixed_at, ?) WHERE id=?", (now, now, now, row["id"]))
                _history(conn, row["id"], "system", row["status"], "verified",
                         f"{rescan_label} no longer detects this issue")
                stats["verified"] += 1
    conn.commit()
    return stats


def _get(conn, user, vuln_id) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM vulnerabilities WHERE id=?", (vuln_id,)).fetchone()
    if not row or (user["role"] != "admin" and row["user_id"] != user["id"]):
        raise VulnError("Vulnerability not found.")
    return row


def list_vulns(conn, user, status: str | None = None, website_id: int | None = None) -> list[dict]:
    sql = ("SELECT v.*, w.hostname, u.email AS customer_email, "
           "CASE WHEN v.status IN ('open','in_progress') AND v.due_date < date('now') THEN 1 ELSE 0 END AS overdue "
           "FROM vulnerabilities v JOIN websites w ON w.id=v.website_id JOIN users u ON u.id=v.user_id WHERE 1=1")
    params: tuple = ()
    if user["role"] != "admin":
        sql += " AND v.user_id=?"
        params += (user["id"],)
    if status:
        sql += " AND v.status=?"
        params += (status,)
    if website_id is not None:
        sql += " AND v.website_id=?"
        params += (website_id,)
    sql += (" ORDER BY CASE v.status WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1 WHEN 'fixed' THEN 2 "
            "WHEN 'accepted_risk' THEN 3 ELSE 4 END, CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
            "WHEN 'medium' THEN 2 ELSE 3 END, v.due_date")
    return rows(conn.execute(sql, params))


def get_vuln(conn, user, vuln_id: int) -> tuple[dict, list[dict]]:
    row = _get(conn, user, vuln_id)
    hist = rows(conn.execute("SELECT * FROM vuln_history WHERE vuln_id=? ORDER BY id", (vuln_id,)))
    return dict(row), hist


def update_vuln(conn, user, vuln_id: int, *, status: str | None = None, owner: str | None = None,
                due_date: str | None = None, note: str = "", ip: str | None = None) -> dict:
    row = _get(conn, user, vuln_id)
    changes = {}
    if status is not None and status != row["status"]:
        if status not in MANUAL_STATUSES:
            raise VulnError("Status 'verified' is set automatically when a re-scan confirms the fix.")
        changes["status"] = status
        if status == "fixed":
            changes["fixed_at"] = utcnow()
    if owner is not None:
        changes["owner"] = owner.strip()[:120] or None
    if due_date is not None:
        try:
            changes["due_date"] = date.fromisoformat(due_date).isoformat()
        except ValueError:
            raise VulnError("Due date must look like 2027-01-31.")
    if not changes and not note:
        return dict(row)
    changes["updated_at"] = utcnow()
    sets = ", ".join(f"{k}=?" for k in changes)
    conn.execute(f"UPDATE vulnerabilities SET {sets} WHERE id=?", (*changes.values(), vuln_id))
    detail = ", ".join(f"{k}={v}" for k, v in changes.items() if k not in ("updated_at", "fixed_at"))
    _history(conn, vuln_id, user["email"], row["status"], changes.get("status", row["status"]),
             (note[:300] + (" | " if note and detail else "") + detail) or None, user["id"])
    conn.commit()
    audit.log(conn, "vuln.update", user=user, target=f"vuln:{vuln_id}", details=detail or note[:200], ip=ip)
    return dict(_get(conn, user, vuln_id))


def apply_approval(conn, approver: dict, finding_id: int, decision: str) -> None:
    """Link Phase 1 approvals to vulnerability records (no website is changed)."""
    f = conn.execute("SELECT website_id, check_id FROM findings WHERE id=?", (finding_id,)).fetchone()
    if not f:
        return
    v = conn.execute("SELECT * FROM vulnerabilities WHERE website_id=? AND source='website' AND check_id=?",
                     (f["website_id"], f["check_id"])).fetchone()
    if not v:
        return
    target = "in_progress" if decision == "approved" else "accepted_risk"
    if v["status"] in ("open", "in_progress") and v["status"] != target:
        conn.execute("UPDATE vulnerabilities SET status=?, updated_at=? WHERE id=?", (target, utcnow(), v["id"]))
        _history(conn, v["id"], approver["email"], v["status"], target,
                 "Remediation plan approved" if decision == "approved" else "Remediation rejected - risk accepted",
                 approver["id"])
        conn.commit()


def summary(conn, user) -> dict:
    where, params = ("", ()) if user["role"] == "admin" else (" WHERE user_id=?", (user["id"],))
    by_status = {s: 0 for s in STATUSES}
    for r in conn.execute(f"SELECT status, COUNT(*) c FROM vulnerabilities{where} GROUP BY status", params):
        by_status[r["status"]] = r["c"]
    overdue = conn.execute(
        "SELECT COUNT(*) FROM vulnerabilities WHERE status IN ('open','in_progress') AND due_date < date('now')"
        + ("" if user["role"] == "admin" else " AND user_id=?"), params).fetchone()[0]
    return {"by_status": by_status, "overdue": overdue,
            "active": by_status["open"] + by_status["in_progress"]}
