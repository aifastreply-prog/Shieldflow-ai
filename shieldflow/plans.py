"""Plan limits and who may use what ("entitlements").

Limits (documented in docs/ARCHITECTURE.md):

| Plan         | Websites | Auto re-scan     | Manual scans/day | Email checks/month | Assistant msgs/day |
|--------------|----------|------------------|------------------|--------------------|--------------------|
| Starter      | 2        | weekly           | 10               | 10                 | 20                 |
| Professional | 10       | daily or weekly  | 40               | 60                 | 100                |
| Business     | 25       | daily or weekly  | 100              | 200                | 300                |
| Enterprise   | 100*     | daily or weekly  | 300*             | 1000*              | 1000*              |
(* default; admin agrees custom terms)

Phase 5 additions:
| Plan         | Public storage URL checks/day | Scheduled reports           |
|--------------|-------------------------------|-----------------------------|
| Starter      | 5                             | 1 (monthly only)            |
| Professional | 20                            | 5 (weekly or monthly)       |
| Business     | 50                            | 10 (weekly or monthly)      |
| Enterprise   | 200*                          | 25* (weekly or monthly)     |
Compliance checklists, incidents, PDF/CSV downloads are included in every plan.

Status rules: trialing (14 days) and active can use everything in their plan. past_due, paused and
canceled are read-only: you can still sign in, see findings, reports and invoices, and export your
data, but you can't add websites or run new checks until payment is sorted. Admins are not limited.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

LIMITS = {
    "starter": {"websites": 2, "schedules": ("off", "weekly"), "scans_per_day": 10, "email_checks_per_month": 10,
                "assistant_per_day": 20,
                "cloud_checks_per_day": 5, "report_schedules": 1, "report_frequencies": ("monthly",)},
    "professional": {"websites": 10, "schedules": ("off", "daily", "weekly"), "scans_per_day": 40,
                     "email_checks_per_month": 60, "assistant_per_day": 100,
                     "cloud_checks_per_day": 20, "report_schedules": 5, "report_frequencies": ("weekly", "monthly")},
    "business": {"websites": 25, "schedules": ("off", "daily", "weekly"), "scans_per_day": 100,
                 "email_checks_per_month": 200, "assistant_per_day": 300,
                 "cloud_checks_per_day": 50, "report_schedules": 10, "report_frequencies": ("weekly", "monthly")},
    "enterprise": {"websites": 100, "schedules": ("off", "daily", "weekly"), "scans_per_day": 300,
                   "email_checks_per_month": 1000, "assistant_per_day": 1000,
                   "cloud_checks_per_day": 200, "report_schedules": 25, "report_frequencies": ("weekly", "monthly")},
}
ENTITLED = ("trialing", "active")
TRIAL_DAYS = 14


from .ratelimit import RateLimitError


class PlanLimitError(RateLimitError):
    """Raised when an action is outside the customer's plan or their subscription is not in good standing."""


def subscription(conn: sqlite3.Connection, user_id: int) -> dict | None:
    row = conn.execute("SELECT s.*, p.name AS plan_name, p.price_cad_cents AS list_price_cents FROM subscriptions s "
                       "JOIN plans p ON p.code=s.plan_code WHERE s.user_id=? ORDER BY s.id DESC LIMIT 1",
                       (user_id,)).fetchone()
    return dict(row) if row else None


def limits_for(conn, user: dict) -> dict:
    sub = subscription(conn, user["id"])
    return LIMITS.get(sub["plan_code"], LIMITS["starter"]) if sub else LIMITS["starter"]


def _check_entitled(conn, user: dict) -> dict:
    sub = subscription(conn, user["id"])
    if not sub:
        raise PlanLimitError("Choose a plan first (💳 Billing & Plan).")
    if sub["status"] not in ENTITLED:
        msg = {"past_due": "Your payment is overdue. Pay your invoice in 💳 Billing & Plan to continue.",
               "paused": "Your subscription is paused. Contact us to resume it.",
               "canceled": "Your subscription is canceled. Choose a plan in 💳 Billing & Plan to continue."}
        raise PlanLimitError(msg.get(sub["status"], "Your subscription is not active.") +
                             " Until then your account is read-only (you can still view and export your data).")
    return sub


def check(conn: sqlite3.Connection, user: dict, action: str, *, owner_id: int | None = None, value=None) -> None:
    """Raise PlanLimitError if `action` is not allowed. Admin users acting for themselves are unlimited;
    when an admin acts on a customer's site, the customer's plan applies (owner_id)."""
    if owner_id is not None and owner_id != user["id"]:
        row = conn.execute("SELECT * FROM users WHERE id=?", (owner_id,)).fetchone()
        user = dict(row) if row else user
    if user.get("role") == "admin":
        return
    sub = _check_entitled(conn, user)
    lim = LIMITS.get(sub["plan_code"], LIMITS["starter"])
    now = datetime.now(timezone.utc)
    if action == "add_website":
        n = conn.execute("SELECT COUNT(*) FROM websites WHERE user_id=?", (user["id"],)).fetchone()[0]
        if n >= lim["websites"]:
            raise PlanLimitError(f"Your {sub['plan_name']} plan allows {lim['websites']} website(s). "
                                 "Upgrade in 💳 Billing & Plan to add more.")
    elif action == "schedule":
        if value not in lim["schedules"]:
            raise PlanLimitError(f"'{value}' re-scans are not included in {sub['plan_name']} "
                                 f"(allowed: {', '.join(lim['schedules'])}). Upgrade to use daily re-scans.")
    elif action == "scan":
        since = (now - timedelta(days=1)).replace(microsecond=0).isoformat()
        n = conn.execute("SELECT COUNT(*) FROM scans WHERE user_id=? AND started_at>=?", (user["id"], since)).fetchone()[0]
        if n >= lim["scans_per_day"]:
            raise PlanLimitError(f"Daily scan limit reached ({lim['scans_per_day']} per 24 h on {sub['plan_name']}).")
    elif action == "email_check":
        month = now.strftime("%Y-%m")
        n = conn.execute("SELECT COUNT(*) FROM email_checks WHERE user_id=? AND substr(checked_at,1,7)=?",
                         (user["id"], month)).fetchone()[0]
        if n >= lim["email_checks_per_month"]:
            raise PlanLimitError(f"Monthly email-check limit reached ({lim['email_checks_per_month']} on "
                                 f"{sub['plan_name']}).")
    elif action == "assistant":
        since = (now - timedelta(days=1)).replace(microsecond=0).isoformat()
        n = conn.execute("SELECT COUNT(*) FROM chat_messages WHERE user_id=? AND role='user' AND created_at>=?",
                         (user["id"], since)).fetchone()[0]
        if n >= lim["assistant_per_day"]:
            raise PlanLimitError(f"Daily assistant limit reached ({lim['assistant_per_day']} messages on "
                                 f"{sub['plan_name']}).")
    elif action == "cloud_check":
        since = (now - timedelta(days=1)).replace(microsecond=0).isoformat()
        n = conn.execute("SELECT COUNT(*) FROM cloud_storage_checks WHERE user_id=? AND checked_at>=?",
                         (user["id"], since)).fetchone()[0]
        if n >= lim["cloud_checks_per_day"]:
            raise PlanLimitError(f"Daily storage-URL check limit reached ({lim['cloud_checks_per_day']} per 24 h on "
                                 f"{sub['plan_name']}).")
    elif action == "report_schedule":
        if value is not None and value not in lim["report_frequencies"]:
            raise PlanLimitError(f"'{value}' reports are not included in {sub['plan_name']} "
                                 f"(allowed: {', '.join(lim['report_frequencies'])}).")
        n = conn.execute("SELECT COUNT(*) FROM report_schedules WHERE user_id=? AND active=1", (user["id"],)).fetchone()[0]
        if n >= lim["report_schedules"]:
            raise PlanLimitError(f"Your {sub['plan_name']} plan allows {lim['report_schedules']} active report "
                                 "schedule(s). Upgrade in 💳 Billing & Plan for more.")
    elif action == "use":
        pass  # entitlement only (trialing/active) - checked above
    else:
        raise ValueError(f"unknown action {action}")


def usage(conn, user: dict) -> dict:
    now = datetime.now(timezone.utc)
    day = (now - timedelta(days=1)).replace(microsecond=0).isoformat()
    one = lambda sql, p: conn.execute(sql, p).fetchone()[0]
    return {"websites": one("SELECT COUNT(*) FROM websites WHERE user_id=?", (user["id"],)),
            "scans_per_day": one("SELECT COUNT(*) FROM scans WHERE user_id=? AND started_at>=?", (user["id"], day)),
            "email_checks_per_month": one("SELECT COUNT(*) FROM email_checks WHERE user_id=? AND substr(checked_at,1,7)=?",
                                          (user["id"], now.strftime("%Y-%m"))),
            "assistant_per_day": one("SELECT COUNT(*) FROM chat_messages WHERE user_id=? AND role='user' AND created_at>=?",
                                     (user["id"], day))}
