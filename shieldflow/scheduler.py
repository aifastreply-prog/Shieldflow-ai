"""Scheduled re-scans (daily / weekly).

How it runs:
* A small background thread inside the app checks every few minutes for sites that are due.
* If the host was asleep (free Codespaces stop when idle, Replit/Streamlit Cloud apps sleep),
  nothing runs while it sleeps. When it wakes up, due scans run on the next check, or press
  "Run due scans now" (admin) / call POST /api/admin/run-due-scans.
* Scheduled scans obey the same rate limits as manual scans; if a limit is hit the scan is
  postponed 30 minutes instead of being forced.
"""
from __future__ import annotations

import logging
import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Callable

from . import audit, email_security, workflow
from .auth import get_user
from .config import Settings
from .ratelimit import RateLimitError
from .websites import SCHEDULES

log = logging.getLogger("shieldflow.scheduler")
POSTPONE_MINUTES = 30
MAX_PER_RUN = 10


def _iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat()


def run_due_scans(conn: sqlite3.Connection, settings: Settings, *, now: datetime | None = None,
                  scan_fn: Callable | None = None, email_fn: Callable | None = None,
                  limit: int = MAX_PER_RUN) -> list[dict]:
    """Run every scheduled scan that is due. Returns a list of what happened."""
    now = now or datetime.now(timezone.utc)
    scan_fn = scan_fn or (lambda c, u, wid: workflow.run_scan(c, u, wid, settings, trigger="scheduler"))
    email_fn = email_fn or (lambda c, u, wid: email_security.run_email_check(c, u, wid, cooldown_seconds=0,
                                                                            actor="scheduler"))
    due = conn.execute("SELECT * FROM websites WHERE schedule != 'off' AND next_scan_at IS NOT NULL "
                       "AND next_scan_at <= ? ORDER BY next_scan_at LIMIT ?", (_iso(now), limit)).fetchall()
    results = []
    for site in due:
        owner = get_user(conn, site["user_id"])
        if not owner or not owner["is_active"]:
            continue
        outcome = {"website_id": site["id"], "hostname": site["hostname"]}
        try:
            scan = scan_fn(conn, owner, site["id"])
            outcome["scan"] = f"#{scan['id']} {scan['status']}"
            if site["email_domain"]:   # re-check email security if it was checked before
                try:
                    chk = email_fn(conn, owner, site["id"])
                    outcome["email"] = f"#{chk['id']} {chk['status']}"
                except (RateLimitError, email_security.EmailCheckError) as exc:
                    outcome["email"] = f"skipped: {exc}"
            next_at = now + timedelta(days=SCHEDULES[site["schedule"]])
        except RateLimitError as exc:
            from .plans import PlanLimitError
            outcome["scan"] = f"postponed: {exc}"
            # plan problem (e.g. subscription past due): try again tomorrow, not every 30 minutes
            next_at = now + (timedelta(days=1) if isinstance(exc, PlanLimitError) else timedelta(minutes=POSTPONE_MINUTES))
        except Exception as exc:  # keep going with the other sites
            outcome["scan"] = f"error: {type(exc).__name__}: {str(exc)[:150]}"
            next_at = now + timedelta(minutes=POSTPONE_MINUTES)
        conn.execute("UPDATE websites SET next_scan_at=? WHERE id=?", (_iso(next_at), site["id"]))
        conn.commit()
        outcome["next_scan_at"] = _iso(next_at)
        audit.log(conn, "schedule.run", email="scheduler", target=f"website:{site['id']}", details=outcome)
        results.append(outcome)
    return results


# ---------------- background thread ----------------

_thread: threading.Thread | None = None
_lock = threading.Lock()
last_run: dict = {"at": None, "results": [], "error": None}


def start_background(get_conn: Callable[[], sqlite3.Connection], settings: Settings) -> bool:
    """Start the background checker once per process. Returns True if running."""
    global _thread
    if os.environ.get("SCHEDULER_ENABLED", "1").strip().lower() in ("0", "false", "no", "off"):
        return False
    interval = max(60, int(os.environ.get("SCHEDULER_INTERVAL_SECONDS", "300") or 300))
    with _lock:
        if _thread and _thread.is_alive():
            return True

        def loop():
            while True:
                try:
                    c = get_conn()
                    try:
                        last_run["results"] = run_due_scans(c, settings)
                        from .billing import run_lifecycle   # advance SIMULATED subscriptions (trials, renewals)
                        last_run["billing"] = run_lifecycle(c)
                        from .agents.reporting import run_daily_automation, run_due_reports   # Phase 5
                        last_run["reports"] = run_due_reports(c)
                        last_run["automation"] = run_daily_automation(c)
                        last_run["error"] = None
                    finally:
                        c.close()
                except Exception as exc:  # pragma: no cover - logged, never crashes the app
                    last_run["error"] = str(exc)[:300]
                    log.exception("scheduler run failed")
                last_run["at"] = _iso(datetime.now(timezone.utc))
                time.sleep(interval)

        _thread = threading.Thread(target=loop, name="shieldflow-scheduler", daemon=True)
        _thread.start()
        return True
