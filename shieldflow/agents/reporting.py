"""Reporting Agent + Business Automation Agent - scheduled work (Phase 5).

* Report schedules (weekly / monthly, executive or technical PDF). When one is due, the Reporting Agent
  builds the PDF (stored, downloadable at once) and the Business Automation Agent PROPOSES delivering it
  ('deliver_report' approval). Delivery happens only after a person approves, and even then it goes to the
  simulated outbox unless the admin turned real sending on (see outbox.py).
* Customers can only schedule reports to their OWN account email. Admins may choose the recipient.
* Daily automation: renewal / trial-ending reminder drafts for the admin (once per 24 h).
* Everything runs through the same five-stage workflow and is logged.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

from .. import analytics, audit, plans
from ..auth import get_user
from ..db import rows, utcnow
from ..outbox import EMAIL_RE
from .bus import STAGES, WorkflowBus
from .roles import BusinessAutomationAgent, ReportingAgent

FREQUENCIES = {"weekly": 7, "monthly": 30}
LABEL = "Rule-based report builder (no AI used)"


class ScheduleError(Exception):
    pass


def _iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat()


def _next(frequency: str, after: datetime) -> datetime:
    if frequency == "monthly":
        y, m = after.year, after.month + 1
        if m > 12:
            y, m = y + 1, 1
        day = min(after.day, 28)
        return after.replace(year=y, month=m, day=day)
    return after + timedelta(days=FREQUENCIES[frequency])


def create_schedule(conn: sqlite3.Connection, user: dict, *, kind: str, frequency: str,
                    recipient_email: str | None = None, owner_id: int | None = None, ip: str | None = None) -> dict:
    if kind not in analytics.KINDS:
        raise ScheduleError("Report type must be executive or technical.")
    if frequency not in FREQUENCIES:
        raise ScheduleError("Frequency must be weekly or monthly.")
    uid = analytics.owner_for(user, owner_id)
    owner = get_user(conn, uid)
    if not owner:
        raise ScheduleError("Customer not found.")
    to = (recipient_email or owner["email"]).strip().lower()
    if user["role"] != "admin" and to != owner["email"].lower():
        raise ScheduleError("Reports can only be sent to your own account email.")
    if not EMAIL_RE.match(to):
        raise ScheduleError("Enter a valid email address.")
    plans.check(conn, user, "report_schedule", owner_id=uid, value=frequency)
    now = datetime.now(timezone.utc)
    cur = conn.execute("INSERT INTO report_schedules(user_id, kind, frequency, recipient_email, active, next_run_at, "
                       "created_at) VALUES (?,?,?,?,1,?,?)", (uid, kind, frequency, to, _iso(now), utcnow()))
    conn.commit()
    audit.log(conn, "report_schedule.created", user=user, target=f"report_schedule:{cur.lastrowid}",
              details={"kind": kind, "frequency": frequency, "owner_id": uid}, ip=ip)
    return get_schedule(conn, user, cur.lastrowid)


def get_schedule(conn, user, schedule_id: int) -> dict:
    r = conn.execute("SELECT * FROM report_schedules WHERE id=?", (schedule_id,)).fetchone()
    if not r or (user["role"] != "admin" and r["user_id"] != user["id"]):
        raise ScheduleError("Schedule not found.")
    return dict(r)


def list_schedules(conn, user) -> list[dict]:
    sql = "SELECT s.*, u.email AS owner_email FROM report_schedules s JOIN users u ON u.id=s.user_id"
    if user["role"] == "admin":
        return rows(conn.execute(sql + " ORDER BY s.id DESC"))
    return rows(conn.execute(sql + " WHERE s.user_id=? ORDER BY s.id DESC", (user["id"],)))


def set_active(conn, user, schedule_id: int, active: bool, ip: str | None = None) -> dict:
    s = get_schedule(conn, user, schedule_id)
    if active and not s["active"]:
        plans.check(conn, user, "report_schedule", owner_id=s["user_id"], value=s["frequency"])
    conn.execute("UPDATE report_schedules SET active=? WHERE id=?", (1 if active else 0, schedule_id))
    conn.commit()
    audit.log(conn, "report_schedule." + ("resumed" if active else "paused"), user=user,
              target=f"report_schedule:{schedule_id}", ip=ip)
    return get_schedule(conn, user, schedule_id)


def delete_schedule(conn, user, schedule_id: int, ip: str | None = None) -> None:
    get_schedule(conn, user, schedule_id)
    conn.execute("DELETE FROM report_schedules WHERE id=?", (schedule_id,))
    conn.commit()
    audit.log(conn, "report_schedule.deleted", user=user, target=f"report_schedule:{schedule_id}", ip=ip)


def _run_one(conn, sched: dict, actor: dict, trigger: str) -> dict:
    owner = get_user(conn, sched["user_id"])
    rep, ba = ReportingAgent(), BusinessAutomationAgent()
    bus = WorkflowBus(conn, actor=actor, owner_id=owner["id"], website_id=None, trigger=trigger, ai_mode=LABEL)
    bus.start()
    bus.enter(STAGES[0], [rep.name])
    ov = analytics.overview(conn, owner, owner["id"])
    bus.send(rep, rep.name, "report_data_loaded", {"websites": ov["websites"], "avg_score": ov["avg_score"]})
    bus.stage_summary(f"Loaded data for {ov['websites']} website(s).")
    bus.enter(STAGES[1], [rep.name])
    bus.require(rep, "write_report")
    gen = analytics.generate(conn, owner, sched["kind"], "pdf", owner_id=owner["id"], source="scheduled",
                             schedule_id=sched["id"])
    bus.activity(rep, "done", f"Built {sched['kind']} PDF report #{gen['id']} ({gen['size']} bytes).")
    bus.stage_summary(f"Report #{gen['id']} built and saved (download it on the Reports page).")
    bus.enter(STAGES[2], [ba.name])
    bus.stage_summary("No risk decision needed for a scheduled report.")
    bus.enter(STAGES[3], [ba.name])
    pending = conn.execute("SELECT 1 FROM approvals WHERE action_type='deliver_report' AND status='pending' AND "
                           "json_extract(payload,'$.schedule_id')=?", (sched["id"],)).fetchone()
    proposed = False
    if not pending:
        bus.propose(ba, "deliver_report", f"Deliver the {sched['frequency']} {sched['kind']} report to "
                                       f"{sched['recipient_email']} (simulated unless real sending is on)",
                    payload={"schedule_id": sched["id"], "report_id": gen["id"], "to": sched["recipient_email"],
                             "subject": f"Your {sched['frequency']} ShieldFlow AI {sched['kind']} security report",
                             "body": (f"Hi,\n\nAttached is your {sched['frequency']} {sched['kind']} security report "
                                      f"from ShieldFlow AI. Average website score: "
                                      f"{ov['avg_score'] if ov['avg_score'] is not None else 'no scans yet'}"
                                      f"{'/100' if ov['avg_score'] is not None else ''}; open issues: "
                                      f"{sum(ov['open_vulns'].values())}.\n\n{analytics.REPORT_DISCLAIMER}\n\n"
                                      "ShieldFlow AI"), "mode": LABEL})
        proposed = True
    bus.activity(ba, "waiting" if proposed else "done",
                 "Delivery waiting for approval." if proposed else "A delivery for this schedule is already waiting; "
                 "not proposed again.")
    bus.enter(STAGES[4], [rep.name])
    bus.activity(rep, "done", "Scheduled report run finished.")
    bus.finish()
    return {"schedule_id": sched["id"], "report_id": gen["id"], "run_id": bus.run_id, "delivery_proposed": proposed}


def run_due_reports(conn: sqlite3.Connection, *, now: datetime | None = None, limit: int = 10) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    due = rows(conn.execute("SELECT * FROM report_schedules WHERE active=1 AND next_run_at<=? ORDER BY next_run_at LIMIT ?",
                            (_iso(now), limit)))
    out = []
    for s in due:
        owner = get_user(conn, s["user_id"])
        if not owner or not owner["is_active"]:
            conn.execute("UPDATE report_schedules SET active=0 WHERE id=?", (s["id"],))
            conn.commit()
            continue
        try:
            plans.check(conn, owner, "use")
            res = _run_one(conn, s, owner, "scheduler:report")
            nxt = _next(s["frequency"], now)
            conn.execute("UPDATE report_schedules SET last_run_at=?, next_run_at=? WHERE id=?", (_iso(now), _iso(nxt), s["id"]))
        except plans.PlanLimitError as exc:
            res = {"schedule_id": s["id"], "skipped": str(exc)}
            conn.execute("UPDATE report_schedules SET next_run_at=? WHERE id=?", (_iso(now + timedelta(days=1)), s["id"]))
        except Exception as exc:   # keep going with other schedules
            res = {"schedule_id": s["id"], "error": f"{type(exc).__name__}: {str(exc)[:150]}"}
            conn.execute("UPDATE report_schedules SET next_run_at=? WHERE id=?", (_iso(now + timedelta(hours=1)), s["id"]))
        conn.commit()
        audit.log(conn, "report_schedule.run", email="scheduler", target=f"report_schedule:{s['id']}", details=res)
        out.append(res)
    return out


def run_now(conn, user, schedule_id: int, ip: str | None = None) -> dict:
    """Run one schedule immediately (button in the app). Does not change the regular timetable."""
    s = get_schedule(conn, user, schedule_id)
    owner = get_user(conn, s["user_id"])
    plans.check(conn, owner, "use")
    res = _run_one(conn, s, user, "manual:report")
    conn.execute("UPDATE report_schedules SET last_run_at=? WHERE id=?", (utcnow(), schedule_id))
    conn.commit()
    audit.log(conn, "report_schedule.run_now", user=user, target=f"report_schedule:{schedule_id}", details=res, ip=ip)
    return res


def run_daily_automation(conn: sqlite3.Connection, *, now: datetime | None = None) -> dict:
    """Once per 24 h: prepare renewal / trial-ending reminder drafts for the first active admin (approval needed)."""
    from .automation import draft_renewal_reminders
    now = now or datetime.now(timezone.utc)
    since = _iso(now - timedelta(hours=24))
    if conn.execute("SELECT 1 FROM workflow_runs WHERE trigger='scheduler:reminder_drafts' AND started_at>=?",
                    (since,)).fetchone():
        return {"skipped": "already ran in the last 24 hours"}
    admin = conn.execute("SELECT * FROM users WHERE role='admin' AND is_active=1 ORDER BY id LIMIT 1").fetchone()
    if not admin:
        return {"skipped": "no admin account"}
    return draft_renewal_reminders(conn, dict(admin), trigger="scheduler:reminder_drafts")
