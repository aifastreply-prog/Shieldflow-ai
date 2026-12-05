"""Business Automation: renewal and trial-ending reminder DRAFTS for the admin (never sent).

Phase 4: built from real billing data (billing.renewal_candidates): active subscriptions that
renew within REMINDER_DAYS days and trials that end within REMINDER_DAYS days. Each draft shows the
real price, the sales tax that will be added (if TAX_ENABLED) and the renewal date. Drafts go
through the agent workflow and wait as pending approvals. Phase 5: approving one places it in the
outbox - SIMULATED (not sent) unless the admin switched real sending on (EMAIL_SENDING_ENABLED, see
outbox.py). Nothing is sent without approval. The scheduler also prepares these drafts once a day
(run_daily_automation). Customer data is not sent to any AI service for this.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .. import billing, tax
from .bus import STAGES, WorkflowBus
from .roles import BusinessAutomationAgent, ReportingAgent

TEMPLATE_LABEL = "Rule-based template (no AI used for customer data)"
REMINDER_DAYS = 7


def draft_renewal_reminders(conn, admin: dict, ip: str | None = None, days: int = REMINDER_DAYS,
                            trigger: str = "admin:reminder_drafts") -> dict:
    if admin.get("role") != "admin":
        raise PermissionError("Only admins can draft customer reminders.")
    ba, rep = BusinessAutomationAgent(), ReportingAgent()
    bus = WorkflowBus(conn, actor=admin, owner_id=admin["id"], website_id=None, trigger=trigger,
                      ai_mode=TEMPLATE_LABEL, ip=ip)
    bus.start()
    bus.enter(STAGES[0], [ba.name])
    customers = [c for c in billing.renewal_candidates(conn, days) if c.get("email")]
    bus.send(ba, ba.name, "renewals_loaded", {"count": len(customers), "days": days})
    bus.activity(ba, "done", f"Found {len(customers)} subscription(s) renewing or ending a trial in {days} days.")
    bus.stage_summary(f"{len(customers)} upcoming renewal(s)/trial end(s).")

    bus.enter(STAGES[1], [ba.name])
    since = (datetime.now(timezone.utc) - timedelta(days=25)).replace(microsecond=0).isoformat()
    todo = []
    for c in customers:
        already = conn.execute("SELECT 1 FROM approvals WHERE action_type='email_draft' AND payload LIKE ? "
                               "AND created_at>=?", (f'%"customer_id": {c["user_id"]},%', since)).fetchone()
        if not already:
            todo.append(c)
    bus.stage_summary(f"{len(todo)} customer(s) need a draft (others got one in the last 25 days).")

    bus.enter(STAGES[2], [ba.name])
    bus.stage_summary("No risk decision needed for reminder drafts.")

    bus.enter(STAGES[3], [ba.name])
    for c in todo:
        price = billing.monthly_price(c)
        t = tax.compute(price, c.get("province") or "ON")
        trial = c["status"] == "trialing"
        date = (c["trial_end"] if trial else c["current_period_end"] or "")[:10]
        money = f"CA${price / 100:,.2f}/month" + (f" + {t['label']} = CA${t['total_cents'] / 100:,.2f}"
                                                  if t["tax_cents"] else "")
        if trial:
            subject = "Your ShieldFlow AI free trial ends soon"
            msg = (f"Your free trial of the {c['plan_name']} plan ends on {date}. To keep monitoring your website, "
                   f"choose 'Billing & Plan' in the app and complete checkout ({money}). If you do nothing, your "
                   "account becomes read-only - your data stays available to view and export.")
        else:
            subject = "Your ShieldFlow AI subscription renews soon"
            msg = (f"Your {c['plan_name']} plan renews on {date} for {money}. Nothing to do if you'd like to "
                   "continue. To change or cancel, open 'Billing & Plan' in the app before that date.")
        body = f"Hi {c['full_name'] or 'there'},\n\n{msg}\n\nQuestions? Just reply.\n\nThanks,\nShieldFlow AI"
        bus.propose(ba, "email_draft", f"Email draft to {c['email']}: "
                                       f"{'trial ending' if trial else 'renewal'} {date}",
                    payload={"customer_id": c["user_id"], "to": c["email"], "subject": subject, "body": body,
                             "mode": TEMPLATE_LABEL, "renewal_date": date, "amount_cents": t["total_cents"]})
    bus.activity(ba, "waiting" if todo else "done",
                 f"{len(todo)} email draft(s) waiting for approval. Nothing is sent without approval.")
    bus.enter(STAGES[4], [rep.name])
    bus.activity(rep, "done", f"Reminder-draft run finished: {len(todo)} draft(s).")
    bus.finish()
    return {"run_id": bus.run_id, "drafts": len(todo)}


draft_customer_reminders = draft_renewal_reminders   # Phase 3 name kept for compatibility
