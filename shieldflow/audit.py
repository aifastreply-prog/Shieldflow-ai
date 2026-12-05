"""Audit log: a permanent record of important actions (who, what, when)."""
from __future__ import annotations

import json
import sqlite3

from .db import rows, utcnow


def log(conn: sqlite3.Connection, action: str, *, user: dict | None = None,
        target: str | None = None, details: dict | str | None = None,
        ip: str | None = None, email: str | None = None) -> None:
    if isinstance(details, dict):
        details = json.dumps(details, default=str)
    conn.execute(
        "INSERT INTO audit_log(ts, user_id, actor_email, action, target, details, ip) VALUES (?,?,?,?,?,?,?)",
        (utcnow(), user["id"] if user else None, (user or {}).get("email") or email,
         action, target, details, ip),
    )
    conn.commit()


def list_entries(conn: sqlite3.Connection, viewer: dict, limit: int = 200) -> list[dict]:
    """Only admins may read the audit log."""
    if viewer.get("role") != "admin":
        raise PermissionError("Only admins can view the audit log.")
    return rows(conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)))
