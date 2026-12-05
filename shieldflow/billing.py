"""Subscriptions, plan changes, cancellations and invoices (CAD). Provider-agnostic core.

Payment providers live in payments.py: the "Simulated payment (no Stripe key)" provider and
Stripe in TEST mode. ShieldFlow never moves money by itself: refunds are approval records and
the person issues them in Stripe's dashboard.

Lifecycle:  trialing (14 days) -> active -> (past_due) -> canceled ; admin can pause/resume.
Upgrades take effect now with a prorated charge for the rest of the period; downgrades take effect at
the end of the current period (no partial refunds). Cancellation is at the end of the period.
"""
from __future__ import annotations

import calendar
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from html import escape

from . import audit, tax
from .db import rows, utcnow
from .plans import LIMITS, TRIAL_DAYS, subscription

STATUSES = ("trialing", "active", "past_due", "paused", "canceled")
SELF_SERVICE_PLANS = ("starter", "professional", "business")
CANCEL_REASONS = ["Too expensive", "Missing a feature I need", "Not using it enough", "Switching to another service",
                  "Business closed or paused", "Technical problems", "Other"]
RETENTION_OFFER = ("Before you go: you can switch to the Starter plan (CA$29/month) and keep weekly monitoring of "
                   "2 websites, or reply to your last report email and tell us what's missing - we read every "
                   "message. (This is information only; no discount is applied automatically.)")


class BillingError(Exception):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def add_month(dt: datetime, months: int = 1) -> datetime:
    m = dt.month - 1 + months
    y, m = dt.year + m // 12, m % 12 + 1
    return dt.replace(year=y, month=m, day=min(dt.day, calendar.monthrange(y, m)[1]))


def plan_price(conn, plan_code: str, sub: dict | None = None) -> int | None:
    if sub and sub.get("plan_code") == plan_code and sub.get("price_cad_cents") is not None:
        return sub["price_cad_cents"]
    row = conn.execute("SELECT price_cad_cents FROM plans WHERE code=?", (plan_code,)).fetchone()
    if not row:
        raise BillingError("Unknown plan.")
    return row[0]


def monthly_price(sub: dict) -> int:
    """What this subscription costs per month (0 if Enterprise without an agreed price)."""
    if sub.get("price_cad_cents") is not None:
        return sub["price_cad_cents"]
    return sub.get("list_price_cents") or 0


def _event(conn, sub: dict, actor: dict | None, event: str, *, to_status=None, to_plan=None, note=None) -> None:
    conn.execute("INSERT INTO subscription_events(subscription_id, user_id, actor_id, event, from_status, to_status, "
                 "from_plan, to_plan, note, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                 (sub["id"], sub["user_id"], actor["id"] if actor else None, event, sub["status"],
                  to_status or sub["status"], sub["plan_code"], to_plan or sub["plan_code"], note, utcnow()))


def _update(conn, sub_id: int, **cols) -> None:
    cols["updated_at"] = utcnow()
    sets = ", ".join(f"{k}=?" for k in cols)
    conn.execute(f"UPDATE subscriptions SET {sets} WHERE id=?", (*cols.values(), sub_id))


def start_trial(conn, user_id: int, plan_code: str) -> None:
    """Called at registration: a 14-day free trial, no card needed."""
    now = _now()
    cur = conn.execute("INSERT INTO subscriptions(user_id, plan_code, status, created_at, trial_end, updated_at) "
                       "VALUES (?,?, 'trialing', ?,?,?)",
                       (user_id, plan_code, now.isoformat(), (now + timedelta(days=TRIAL_DAYS)).isoformat(), utcnow()))
    sub = dict(conn.execute("SELECT * FROM subscriptions WHERE id=?", (cur.lastrowid,)).fetchone())
    _event(conn, sub, None, "trial_started", note=f"{TRIAL_DAYS}-day trial")


def get_subscription(conn, user: dict) -> dict | None:
    return subscription(conn, user["id"])


def history(conn, user: dict) -> list[dict]:
    return rows(conn.execute("SELECT * FROM subscription_events WHERE user_id=? ORDER BY id DESC LIMIT 100",
                             (user["id"],)))


# ---------------- invoices ----------------

def _next_number(conn) -> str:
    year = _now().year
    n = conn.execute("SELECT COUNT(*) FROM invoices WHERE number LIKE ?", (f"SF-{year}-%",)).fetchone()[0] + 1
    while conn.execute("SELECT 1 FROM invoices WHERE number=?", (f"SF-{year}-{n:06d}",)).fetchone():
        n += 1
    return f"SF-{year}-{n:06d}"


def create_invoice(conn, user_id: int, sub_id: int | None, lines: list[tuple[str, int]], *, provider: str,
                   status: str = "paid", period: tuple[str, str] | None = None, provider_invoice_id: str | None = None,
                   tax_override: dict | None = None, notes: str = "") -> dict:
    """lines = [(description, amount_cents)]. Tax is computed from the customer's province unless the
    payment provider already calculated it (tax_override)."""
    user = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    subtotal = sum(a for _, a in lines)
    t = tax_override or tax.compute(subtotal, user["province"] if user else None)
    now = utcnow()
    cur = conn.execute(
        "INSERT INTO invoices(number, user_id, subscription_id, status, subtotal_cents, tax_cents, tax_rate_bp, "
        "tax_label, province, total_cents, period_start, period_end, provider, provider_invoice_id, billing_name, "
        "billing_email, issued_at, paid_at, notes) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (_next_number(conn), user_id, sub_id, status, subtotal, t["tax_cents"], t.get("rate_bp", 0), t.get("label"),
         t.get("province"), subtotal + t["tax_cents"], period[0] if period else None, period[1] if period else None,
         provider, provider_invoice_id, (user["company"] or user["full_name"] or "") if user else "",
         user["email"] if user else "", now, now if status == "paid" else None, notes))
    inv_id = cur.lastrowid
    for desc, amount in lines:
        conn.execute("INSERT INTO invoice_lines(invoice_id, description, quantity, unit_cents, amount_cents) "
                     "VALUES (?,?,1,?,?)", (inv_id, desc[:300], amount, amount))
    conn.commit()
    return dict(conn.execute("SELECT * FROM invoices WHERE id=?", (inv_id,)).fetchone())


def list_invoices(conn, user: dict) -> list[dict]:
    if user["role"] == "admin":
        return rows(conn.execute("SELECT i.*, u.email FROM invoices i JOIN users u ON u.id=i.user_id ORDER BY i.id DESC"))
    return rows(conn.execute("SELECT * FROM invoices WHERE user_id=? ORDER BY id DESC", (user["id"],)))


def get_invoice(conn, user: dict, invoice_id: int) -> dict:
    row = conn.execute("SELECT * FROM invoices WHERE id=?", (invoice_id,)).fetchone()
    if not row or (user["role"] != "admin" and row["user_id"] != user["id"]):
        raise BillingError("Invoice not found.")
    inv = dict(row)
    inv["lines"] = rows(conn.execute("SELECT * FROM invoice_lines WHERE invoice_id=? ORDER BY id", (invoice_id,)))
    return inv


def render_invoice_html(inv: dict) -> str:
    c = lambda v: f"CA${v / 100:,.2f}"
    lines = "".join(f"<tr><td>{escape(l['description'])}</td><td style='text-align:right'>{c(l['amount_cents'])}</td></tr>"
                    for l in inv["lines"])
    sim = ("<p class='warn'>SIMULATED INVOICE - no real payment was taken (no Stripe key configured).</p>"
           if inv["provider"] == "simulated" else "")
    test = ("<p class='warn'>Stripe TEST MODE - no real money.</p>" if inv["provider"] == "stripe_test" else "")
    period = (f"<p>Service period: {escape((inv['period_start'] or '')[:10])} to {escape((inv['period_end'] or '')[:10])}</p>"
              if inv.get("period_start") else "")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Invoice {escape(inv['number'])}</title>
<style>body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:760px;margin:auto;padding:20px;color:#0f172a}}
table{{width:100%;border-collapse:collapse}}td,th{{padding:8px;border-bottom:1px solid #e5e7eb;text-align:left}}
.warn{{background:#fef3c7;padding:8px 12px;border-radius:8px}} .tot td{{font-weight:700}} small{{color:#64748b}}</style></head>
<body><h1>ShieldFlow AI - Invoice</h1>{sim}{test}
<p><b>Invoice:</b> {escape(inv['number'])}<br><b>Status:</b> {escape(inv['status'].upper())}<br>
<b>Issued:</b> {escape(inv['issued_at'][:10])} (UTC){'<br><b>Paid:</b> ' + escape(inv['paid_at'][:10]) if inv.get('paid_at') else ''}</p>
<p><b>Bill to:</b> {escape(inv.get('billing_name') or '')}<br>{escape(inv.get('billing_email') or '')}<br>
Province: {escape(inv.get('province') or '-')}</p>{period}
<table><tr><th>Description</th><th style='text-align:right'>Amount</th></tr>{lines}
<tr><td>Subtotal</td><td style='text-align:right'>{c(inv['subtotal_cents'])}</td></tr>
<tr><td>{escape(inv.get('tax_label') or 'Tax')}</td><td style='text-align:right'>{c(inv['tax_cents'])}</td></tr>
<tr class='tot'><td>Total (CAD)</td><td style='text-align:right'>{c(inv['total_cents'])}</td></tr></table>
{f"<p>{escape(inv['notes'])}</p>" if inv.get('notes') else ''}
<p><small>All amounts in Canadian dollars. {escape(tax.SMALL_SUPPLIER_NOTE)}</small></p></body></html>"""


# ---------------- lifecycle ----------------

def activate_paid(conn, user_id: int, plan_code: str, *, provider: str, actor: dict | None,
                  provider_customer_id: str | None = None, provider_subscription_id: str | None = None,
                  invoice: bool = True) -> dict:
    """Payment succeeded (simulated checkout, or Stripe told us). Starts a monthly period."""
    sub = subscription(conn, user_id)
    if not sub:
        start_trial(conn, user_id, plan_code)
        sub = subscription(conn, user_id)
    price = plan_price(conn, plan_code, sub)
    if price is None:
        raise BillingError("Enterprise pricing is agreed with an admin first.")
    now = _now()
    end = add_month(now)
    _event(conn, sub, actor, "activated", to_status="active", to_plan=plan_code, note=f"provider={provider}")
    _update(conn, sub["id"], status="active", plan_code=plan_code, current_period_start=now.isoformat(),
            current_period_end=end.isoformat(), cancel_at_period_end=0, canceled_at=None, cancel_reason=None,
            scheduled_plan_code=None, provider=provider, activated_at=sub.get("activated_at") or now.isoformat(),
            provider_customer_id=provider_customer_id or sub.get("provider_customer_id"),
            provider_subscription_id=provider_subscription_id or sub.get("provider_subscription_id"))
    conn.commit()
    if invoice:
        name = conn.execute("SELECT name FROM plans WHERE code=?", (plan_code,)).fetchone()[0]
        create_invoice(conn, user_id, sub["id"], [(f"ShieldFlow AI {name} plan - 1 month", price)], provider=provider,
                       period=(now.isoformat(), end.isoformat()),
                       notes="Simulated payment (no Stripe key) - no real money moved." if provider == "simulated" else "")
    u = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    audit.log(conn, "subscription.activated", user=actor or dict(u), target=f"user:{user_id}",
              details={"plan": plan_code, "provider": provider})
    return subscription(conn, user_id)


def change_plan(conn, user: dict, new_plan: str, *, actor: dict | None = None, ip: str | None = None,
                via_admin: bool = False, price_cents: int | None = None) -> dict:
    """Self-service upgrade/downgrade (or admin-approved change). Returns {'subscription', 'note'}."""
    actor = actor or user
    sub = subscription(conn, user["id"])
    if not sub:
        raise BillingError("No subscription yet.")
    if new_plan not in LIMITS:
        raise BillingError("Unknown plan.")
    if new_plan == "enterprise" and not via_admin:
        raise BillingError("Enterprise is a custom quote. Contact us and an admin will set it up.")
    if new_plan == sub["plan_code"] and price_cents is None:
        raise BillingError("You are already on this plan.")
    if sub["provider"] == "stripe" and sub["status"] == "active" and not via_admin:
        raise BillingError("Change your plan in 'Manage billing (Stripe)'; Stripe calculates the proration. "
                           "Then press 'Sync from Stripe'.")
    if not via_admin:
        n = conn.execute("SELECT COUNT(*) FROM websites WHERE user_id=?", (user["id"],)).fetchone()[0]
        if n > LIMITS[new_plan]["websites"]:
            raise BillingError(f"You have {n} websites; that plan allows {LIMITS[new_plan]['websites']}. "
                               "Delete some websites first.")
    old_price = plan_price(conn, sub["plan_code"], sub) or 0
    new_price = price_cents if price_cents is not None else (plan_price(conn, new_plan) or 0)
    now = _now()
    note = ""
    if sub["status"] != "active":
        _update(conn, sub["id"], plan_code=new_plan, price_cad_cents=price_cents, scheduled_plan_code=None)
        note = "Plan changed. You will pay the new price when your subscription starts."
    elif new_price >= old_price:
        start = datetime.fromisoformat(sub["current_period_start"])
        end = datetime.fromisoformat(sub["current_period_end"])
        frac = max(0.0, min(1.0, (end - now).total_seconds() / max(1.0, (end - start).total_seconds())))
        prorated = round((new_price - old_price) * frac)
        _update(conn, sub["id"], plan_code=new_plan, price_cad_cents=price_cents, scheduled_plan_code=None)
        if prorated > 0:
            create_invoice(conn, user["id"], sub["id"],
                           [(f"Proration: upgrade to {new_plan} for the rest of this period ({frac:.0%})", prorated)],
                           provider=sub["provider"], period=(now.isoformat(), end.isoformat()),
                           notes="Simulated payment (no Stripe key) - no real money moved."
                           if sub["provider"] == "simulated" else "")
        note = (f"Upgrade is effective now. Proration: you were charged CA${prorated / 100:,.2f} (+ tax if enabled) for "
                f"the {frac:.0%} of this period that is left; from {end.date()} you pay CA${new_price / 100:,.2f}/month.")
    else:
        _update(conn, sub["id"], scheduled_plan_code=new_plan)
        note = (f"Downgrade scheduled for {sub['current_period_end'][:10]} (end of the period you've paid for). "
                "No partial refunds; you keep your current plan until then.")
    _event(conn, sub, actor, "plan_change_admin" if via_admin else "plan_change", to_plan=new_plan, note=note)
    conn.commit()
    audit.log(conn, "subscription.plan_change", user=actor, target=f"user:{user['id']}",
              details={"from": sub["plan_code"], "to": new_plan, "price_cents": price_cents, "note": note}, ip=ip)
    return {"subscription": subscription(conn, user["id"]), "note": note}


def cancel(conn, user: dict, reason: str, comment: str = "", *, confirm: bool, ip: str | None = None,
           provider=None) -> dict:
    if not confirm:
        raise BillingError("Please tick the box to confirm the cancellation.")
    if reason not in CANCEL_REASONS:
        raise BillingError("Please choose a reason.")
    sub = subscription(conn, user["id"])
    if not sub or sub["status"] == "canceled":
        raise BillingError("There is no subscription to cancel.")
    if sub["cancel_at_period_end"]:
        raise BillingError("Your subscription is already set to cancel.")
    text = f"{reason}: {comment.strip()[:500]}" if comment.strip() else reason
    if sub["status"] == "active":
        if sub["provider"] == "stripe" and provider is not None:
            provider.set_cancel_at_period_end(sub, True)
        _update(conn, sub["id"], cancel_at_period_end=1, cancel_reason=text)
        _event(conn, sub, user, "cancel_requested", note=f"ends {sub['current_period_end'][:10]}; {text}")
        msg = (f"Your subscription will end on {sub['current_period_end'][:10]}. You keep full access until then "
               "and won't be charged again. You can resume any time before that date.")
    else:
        _update(conn, sub["id"], status="canceled", canceled_at=utcnow(), cancel_reason=text)
        _event(conn, sub, user, "canceled", to_status="canceled", note=text)
        msg = "Your subscription is canceled. Your data stays available (read-only) and you can export it."
    conn.commit()
    audit.log(conn, "subscription.cancel", user=user, target=f"user:{user['id']}", details={"reason": text}, ip=ip)
    return {"subscription": subscription(conn, user["id"]), "message": msg}


def resume(conn, user: dict, ip: str | None = None, provider=None) -> dict:
    sub = subscription(conn, user["id"])
    if not sub or not sub["cancel_at_period_end"] or sub["status"] != "active":
        raise BillingError("Nothing to resume.")
    if sub["provider"] == "stripe" and provider is not None:
        provider.set_cancel_at_period_end(sub, False)
    _update(conn, sub["id"], cancel_at_period_end=0, cancel_reason=None)
    _event(conn, sub, user, "cancel_reverted")
    conn.commit()
    audit.log(conn, "subscription.resume", user=user, target=f"user:{user['id']}", ip=ip)
    return subscription(conn, user["id"])


def set_status(conn, actor: dict, user_id: int, status: str, note: str = "") -> dict:
    """Admin pause/resume, or provider-driven status changes."""
    if status not in STATUSES:
        raise BillingError("Unknown status.")
    sub = subscription(conn, user_id)
    if not sub:
        raise BillingError("No subscription.")
    _event(conn, sub, actor, f"status_{status}", to_status=status, note=note)
    _update(conn, sub["id"], status=status, canceled_at=utcnow() if status == "canceled" else sub.get("canceled_at"))
    conn.commit()
    audit.log(conn, f"subscription.{status}", user=actor, target=f"user:{user_id}", details=note or None)
    return subscription(conn, user_id)


def pay_open_invoice(conn, user: dict, invoice_id: int) -> dict:
    """Simulated provider only: settle an open invoice (e.g. after a simulated failed renewal)."""
    inv = get_invoice(conn, user, invoice_id)
    if inv["provider"] != "simulated":
        raise BillingError("Pay Stripe invoices in 'Manage billing (Stripe)'.")
    if inv["status"] != "open":
        raise BillingError("This invoice is not open.")
    conn.execute("UPDATE invoices SET status='paid', paid_at=?, notes=? WHERE id=?",
                 (utcnow(), "Simulated payment (no Stripe key) - no real money moved.", invoice_id))
    sub = subscription(conn, inv["user_id"])
    if sub and sub["status"] == "past_due":
        _event(conn, sub, user, "payment_recovered", to_status="active")
        _update(conn, sub["id"], status="active")
    conn.commit()
    audit.log(conn, "invoice.paid", user=user, target=f"invoice:{invoice_id}", details={"simulated": True})
    return get_invoice(conn, user, invoice_id)


def run_lifecycle(conn, now: datetime | None = None, *, fail_payment_for: set[int] | None = None) -> list[str]:
    """Advance SIMULATED subscriptions in time (Stripe subscriptions are driven by Stripe events/sync):
    trial end -> past_due, period end -> renew (simulated invoice) / downgrade / cancel."""
    now = now or _now()
    out = []
    subs = rows(conn.execute("SELECT s.*, p.price_cad_cents AS list_price_cents, p.name AS plan_name FROM subscriptions s "
                             "JOIN plans p ON p.code=s.plan_code WHERE s.id IN (SELECT MAX(id) FROM subscriptions "
                             "GROUP BY user_id) AND s.provider='simulated'"))
    for sub in subs:
        if sub["status"] == "trialing" and sub["trial_end"] and datetime.fromisoformat(sub["trial_end"]) <= now:
            _event(conn, sub, None, "trial_ended", to_status="past_due", note="No payment yet")
            _update(conn, sub["id"], status="past_due")
            out.append(f"user {sub['user_id']}: trial ended -> past_due")
        elif sub["status"] == "active" and sub["current_period_end"] and \
                datetime.fromisoformat(sub["current_period_end"]) <= now:
            if sub["cancel_at_period_end"]:
                _event(conn, sub, None, "canceled", to_status="canceled", note="End of period")
                _update(conn, sub["id"], status="canceled", canceled_at=now.isoformat())
                out.append(f"user {sub['user_id']}: canceled at period end")
                continue
            plan = sub["scheduled_plan_code"] or sub["plan_code"]
            if sub["scheduled_plan_code"]:
                _event(conn, sub, None, "downgraded", to_plan=plan)
                allowed = LIMITS[plan]["schedules"]
                conn.execute("UPDATE websites SET schedule='weekly' WHERE user_id=? AND schedule NOT IN (%s)"
                             % ",".join("?" * len(allowed)), (sub["user_id"], *allowed))
            start = datetime.fromisoformat(sub["current_period_end"])
            end = add_month(start)
            price = plan_price(conn, plan, sub if plan == sub["plan_code"] else None) or 0
            name = conn.execute("SELECT name FROM plans WHERE code=?", (plan,)).fetchone()[0]
            failed = fail_payment_for and sub["user_id"] in fail_payment_for
            _update(conn, sub["id"], plan_code=plan, scheduled_plan_code=None, current_period_start=start.isoformat(),
                    current_period_end=end.isoformat(), status="past_due" if failed else "active")
            create_invoice(conn, sub["user_id"], sub["id"], [(f"ShieldFlow AI {name} plan - 1 month (renewal)", price)],
                           provider="simulated", status="open" if failed else "paid",
                           period=(start.isoformat(), end.isoformat()),
                           notes="Simulated renewal - no real money moved." if not failed
                           else "Simulated payment failure - pay this invoice to restore access.")
            _event(conn, sub, None, "renewal_failed" if failed else "renewed",
                   to_status="past_due" if failed else "active", to_plan=plan)
            out.append(f"user {sub['user_id']}: renewal {'FAILED' if failed else 'paid'} ({plan})")
    conn.commit()
    return out


def renewal_candidates(conn, days: int = 7) -> list[dict]:
    now = _now()
    soon = (now + timedelta(days=days)).isoformat()
    return rows(conn.execute(
        "SELECT s.*, u.email, u.full_name, u.province, p.name AS plan_name, p.price_cad_cents AS list_price_cents "
        "FROM subscriptions s JOIN users u ON u.id=s.user_id JOIN plans p ON p.code=s.plan_code "
        "WHERE s.id IN (SELECT MAX(id) FROM subscriptions GROUP BY user_id) AND u.is_active=1 AND "
        "((s.status='active' AND s.cancel_at_period_end=0 AND s.current_period_end<=?) OR "
        " (s.status='trialing' AND s.trial_end<=?))", (soon, soon)))


def request_refund(conn, user: dict, invoice_id: int, reason: str, ip: str | None = None) -> int:
    inv = get_invoice(conn, user, invoice_id)
    if inv["status"] != "paid":
        raise BillingError("Only paid invoices can be refunded.")
    if conn.execute("SELECT 1 FROM approvals WHERE action_type='refund_request' AND status='pending' AND payload LIKE ?",
                    (f'%"invoice_id": {invoice_id},%',)).fetchone():
        raise BillingError("A refund request for this invoice is already waiting.")
    cur = conn.execute(
        "INSERT INTO approvals(user_id, action_type, description, requested_by_agent, status, created_at, payload) "
        "VALUES (?, 'refund_request', ?, ?, 'pending', ?, ?)",
        (inv["user_id"], f"Refund request for invoice {inv['number']} (CA${inv['total_cents'] / 100:,.2f}): "
                         f"{reason.strip()[:300]}", f"Requested by {user['email']}", utcnow(),
         json.dumps({"invoice_id": invoice_id, "number": inv["number"], "reason": reason.strip()[:300]})))
    conn.commit()
    audit.log(conn, "refund.requested", user=user, target=f"invoice:{invoice_id}", ip=ip)
    return cur.lastrowid


def apply_refund_approval(conn, approver: dict, payload: dict) -> str:
    inv = conn.execute("SELECT * FROM invoices WHERE id=?", (payload["invoice_id"],)).fetchone()
    if not inv:
        return "invoice not found"
    if inv["provider"] == "simulated":
        conn.execute("UPDATE invoices SET status='refunded', notes=? WHERE id=?",
                     ("Refund approved (simulated - no real money moved).", inv["id"]))
        result = "simulated invoice marked refunded"
    else:
        conn.execute("UPDATE invoices SET status='refunded', notes=? WHERE id=?",
                     ("Refund approved in ShieldFlow. Issue the refund yourself in the Stripe Dashboard - "
                      "ShieldFlow never moves money.", inv["id"]))
        result = "approved - issue the refund in the Stripe Dashboard yourself"
    conn.commit()
    audit.log(conn, "refund.approved", user=approver, target=f"invoice:{inv['id']}", details=result)
    return result
