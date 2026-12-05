"""Risk Management: a simple risk register.

score = likelihood (1-5) x impact (1-5)
  1-4 Low · 5-9 Medium · 10-16 High · 20-25 Critical
Risks can be added by hand, or SUGGESTED from vulnerabilities. A suggestion is only
an approval request - it is added to the register only after a person approves it.
"""
from __future__ import annotations

import json
import sqlite3

from . import audit
from .db import rows, utcnow

TREATMENTS = ["mitigate", "accept", "transfer", "avoid"]
STATUSES = ["open", "mitigating", "accepted", "closed"]
CATEGORIES = ["Technical", "Email", "Operational", "Compliance", "Third-party", "People"]
SUGGEST_FROM = {"critical": (4, 5), "high": (4, 4)}


class RiskError(Exception):
    pass


def level(score: int) -> str:
    return "Critical" if score >= 20 else "High" if score >= 10 else "Medium" if score >= 5 else "Low"


def _check_scale(v: int, name: str) -> int:
    try:
        v = int(v)
    except (TypeError, ValueError):
        raise RiskError(f"{name} must be a number from 1 to 5.")
    if not 1 <= v <= 5:
        raise RiskError(f"{name} must be from 1 to 5.")
    return v


def _decorate(r: dict) -> dict:
    r["score"] = r["likelihood"] * r["impact"]
    r["level"] = level(r["score"])
    return r


def create_risk(conn: sqlite3.Connection, user: dict, title: str, *, likelihood: int, impact: int,
                description: str = "", category: str = "Technical", treatment: str = "mitigate",
                owner: str = "", website_id: int | None = None, source: str = "manual",
                dedup_key: str | None = None, owner_user_id: int | None = None, ip: str | None = None) -> dict:
    title = (title or "").strip()
    if not title:
        raise RiskError("Please give the risk a title.")
    if category not in CATEGORIES:
        raise RiskError("Unknown category.")
    if treatment not in TREATMENTS:
        raise RiskError("Unknown treatment.")
    lk, im = _check_scale(likelihood, "Likelihood"), _check_scale(impact, "Impact")
    customer_id = owner_user_id or user["id"]
    if website_id is not None:
        from .websites import get_website
        site = get_website(conn, user, website_id)   # must be visible to this user
        customer_id = site["user_id"]
    now = utcnow()
    cur = conn.execute(
        "INSERT INTO risks(user_id, website_id, title, description, category, likelihood, impact, treatment, status, "
        "owner, source, dedup_key, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?, 'open', ?,?,?,?,?,?)",
        (customer_id, website_id, title[:200], description.strip()[:2000], category, lk, im, treatment,
         owner.strip()[:120] or None, source, dedup_key, user["id"], now, now))
    conn.commit()
    audit.log(conn, "risk.create", user=user, target=f"risk:{cur.lastrowid}",
              details={"title": title[:100], "score": lk * im, "source": source}, ip=ip)
    return _decorate(dict(conn.execute("SELECT * FROM risks WHERE id=?", (cur.lastrowid,)).fetchone()))


def get_risk(conn, user, risk_id: int) -> dict:
    row = conn.execute("SELECT * FROM risks WHERE id=?", (risk_id,)).fetchone()
    if not row or (user["role"] != "admin" and row["user_id"] != user.get("id")):
        raise RiskError("Risk not found.")
    return _decorate(dict(row))


def list_risks(conn, user, include_closed: bool = True) -> list[dict]:
    sql = ("SELECT r.*, w.hostname, u.email AS customer_email FROM risks r LEFT JOIN websites w ON w.id=r.website_id "
           "JOIN users u ON u.id=r.user_id WHERE 1=1")
    params: tuple = ()
    if user["role"] != "admin":
        sql += " AND r.user_id=?"
        params += (user["id"],)
    if not include_closed:
        sql += " AND r.status != 'closed'"
    out = [_decorate(r) for r in rows(conn.execute(sql, params))]
    return sorted(out, key=lambda r: (r["status"] == "closed", -r["score"], r["id"]))


def update_risk(conn, user, risk_id: int, ip: str | None = None, **fields) -> dict:
    get_risk(conn, user, risk_id)
    changes = {}
    for k, v in fields.items():
        if v is None:
            continue
        if k in ("likelihood", "impact"):
            changes[k] = _check_scale(v, k.capitalize())
        elif k == "status":
            if v not in STATUSES:
                raise RiskError("Unknown status.")
            changes[k] = v
        elif k == "treatment":
            if v not in TREATMENTS:
                raise RiskError("Unknown treatment.")
            changes[k] = v
        elif k == "owner":
            changes[k] = str(v).strip()[:120] or None
        elif k == "description":
            changes[k] = str(v).strip()[:2000]
        else:
            raise RiskError(f"Field {k} cannot be changed.")
    if changes:
        changes["updated_at"] = utcnow()
        conn.execute(f"UPDATE risks SET {', '.join(f'{k}=?' for k in changes)} WHERE id=?",
                     (*changes.values(), risk_id))
        conn.commit()
        audit.log(conn, "risk.update", user=user, target=f"risk:{risk_id}",
                  details={k: v for k, v in changes.items() if k != "updated_at"}, ip=ip)
    return get_risk(conn, user, risk_id)


def heat_map(conn, user) -> list[list[int]]:
    """5x5 matrix: matrix[impact-1][likelihood-1] = number of open risks."""
    grid = [[0] * 5 for _ in range(5)]
    for r in list_risks(conn, user, include_closed=False):
        grid[r["impact"] - 1][r["likelihood"] - 1] += 1
    return grid


def _already(conn, dedup_key: str) -> bool:
    if conn.execute("SELECT 1 FROM risks WHERE dedup_key=?", (dedup_key,)).fetchone():
        return True
    for (payload,) in conn.execute("SELECT payload FROM approvals WHERE action_type='add_risk' AND status='pending'"):
        try:
            if json.loads(payload or "{}").get("dedup_key") == dedup_key:
                return True
        except ValueError:
            continue
    return False


def suggest_from_vulns(conn: sqlite3.Connection, owner_id: int, website_id: int, insert=None) -> int:
    """Create 'add this risk?' approval requests. Never adds a risk by itself.
    `insert(description, payload)` lets the agent workflow route proposals through its approval gate."""
    vulns = conn.execute("SELECT v.*, w.hostname FROM vulnerabilities v JOIN websites w ON w.id=v.website_id "
                         "WHERE v.website_id=? AND v.status IN ('open','in_progress')", (website_id,)).fetchall()
    created = 0

    def propose(payload: dict, description: str):
        nonlocal created
        if _already(conn, payload["dedup_key"]):
            return
        if insert is not None:
            insert(description, payload)
            created += 1
            return
        conn.execute("INSERT INTO approvals(website_id, user_id, action_type, description, requested_by_agent, status, "
                     "created_at, payload) VALUES (?,?, 'add_risk', ?, 'Security Monitoring Agent', 'pending', ?, ?)",
                     (website_id, owner_id, description, utcnow(), json.dumps(payload)))
        created += 1

    for v in vulns:
        if v["severity"] in SUGGEST_FROM:
            lk, im = SUGGEST_FROM[v["severity"]]
            propose({"dedup_key": f"vuln:{v['id']}", "title": f"{v['title']} on {v['hostname']}",
                     "description": f"Suggested from vulnerability #{v['id']}: {v['recommendation'] or ''}"[:1000],
                     "category": "Email" if v["source"] == "email" else "Technical",
                     "likelihood": lk, "impact": im, "website_id": website_id},
                    f"Add risk to register: '{v['title']}' on {v['hostname']} (likelihood {lk} x impact {im} = {lk * im})")
    for source, cat in (("website", "Technical"), ("email", "Email")):
        mediums = [v for v in vulns if v["severity"] == "medium" and v["source"] == source]
        if mediums:
            host = mediums[0]["hostname"]
            label = "Website hardening gaps" if source == "website" else "Email spoofing protection gaps"
            propose({"dedup_key": f"group:{website_id}:{source}", "title": f"{label} on {host}",
                     "description": "Medium issues: " + "; ".join(v["title"] for v in mediums)[:900],
                     "category": cat, "likelihood": 3, "impact": 3, "website_id": website_id},
                    f"Add risk to register: '{label}' on {host} ({len(mediums)} medium issue(s); 3 x 3 = 9)")
    conn.commit()
    return created


def apply_approval(conn, approver: dict, approval_row) -> dict | None:
    """Called when a person approves an 'add_risk' request."""
    payload = json.loads(approval_row["payload"] or "{}")
    if _already_in_register(conn, payload.get("dedup_key")):
        return None
    return create_risk(conn, approver, payload["title"], likelihood=payload["likelihood"], impact=payload["impact"],
                       description=payload.get("description", ""), category=payload.get("category", "Technical"),
                       website_id=payload.get("website_id"), source="suggested", dedup_key=payload.get("dedup_key"),
                       owner_user_id=approval_row["user_id"])


def _already_in_register(conn, key) -> bool:
    return bool(key and conn.execute("SELECT 1 FROM risks WHERE dedup_key=?", (key,)).fetchone())


def summary(conn, user) -> dict:
    open_risks = list_risks(conn, user, include_closed=False)
    by_level = {lv: 0 for lv in ("Critical", "High", "Medium", "Low")}
    for r in open_risks:
        by_level[r["level"]] += 1
    return {"open": len(open_risks), "by_level": by_level}
