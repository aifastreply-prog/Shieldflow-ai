"""Numbers for the business (admin) dashboard. All money is CAD.

Phase 4: real numbers from subscriptions and invoices (simulated or Stripe test-mode payments are
labelled as such on the invoices themselves).
* MRR  = sum of the monthly price of ACTIVE subscriptions (incl. ones set to cancel at period end, since
         they are still paying for this period). Trials are not revenue and are counted separately.
* ARR  = MRR x 12.
* Revenue collected = paid invoices (excluding sales tax, minus refunded invoices) by paid date.
* Churn (this month) = subscriptions that were paying and became canceled this month, divided by the
         number paying at the start of the month.
* Estimated profit = revenue collected this month - expenses entered for this month.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from .auth import require_admin
from .db import rows, utcnow


def cad(cents: int | None) -> str:
    if cents is None:
        return "Custom"
    return f"CA${cents / 100:,.2f}"


class ExpenseError(Exception):
    pass


def add_expense(conn, admin: dict, month: str, category: str, amount_cents: int, description: str = "") -> int:
    require_admin(admin)
    try:
        datetime.strptime(month, "%Y-%m")
    except ValueError:
        raise ExpenseError("Month must look like 2026-12.")
    if amount_cents < 0 or amount_cents > 100_000_000:
        raise ExpenseError("Amount must be between 0 and 1,000,000 CAD.")
    if not category.strip():
        raise ExpenseError("Category is required.")
    cur = conn.execute("INSERT INTO expenses(month, category, description, amount_cents, created_by, created_at) "
                       "VALUES (?,?,?,?,?,?)", (month, category.strip()[:60], description.strip()[:200], amount_cents,
                                                admin["id"], utcnow()))
    conn.commit()
    from . import audit
    audit.log(conn, "expense.added", user=admin, details={"month": month, "category": category, "cents": amount_cents})
    return cur.lastrowid


def delete_expense(conn, admin: dict, expense_id: int) -> None:
    require_admin(admin)
    conn.execute("DELETE FROM expenses WHERE id=?", (expense_id,))
    conn.commit()
    from . import audit
    audit.log(conn, "expense.deleted", user=admin, target=f"expense:{expense_id}")


def list_expenses(conn, admin: dict, month: str | None = None) -> list[dict]:
    require_admin(admin)
    if month:
        return rows(conn.execute("SELECT * FROM expenses WHERE month=? ORDER BY id DESC", (month,)))
    return rows(conn.execute("SELECT * FROM expenses ORDER BY month DESC, id DESC LIMIT 500"))


def revenue_by_month(conn, months: int = 12) -> list[dict]:
    return rows(conn.execute(
        "SELECT substr(paid_at,1,7) AS month, SUM(subtotal_cents) AS revenue_cents, SUM(tax_cents) AS tax_cents, "
        "COUNT(*) AS invoices FROM invoices WHERE status='paid' AND paid_at IS NOT NULL "
        "GROUP BY month ORDER BY month DESC LIMIT ?", (months,)))[::-1]


def business_stats(conn: sqlite3.Connection, user: dict, monthly_expenses_cents: int = 0,
                   now: datetime | None = None) -> dict:
    require_admin(user)
    now = now or datetime.now(timezone.utc)
    month = now.strftime("%Y-%m")
    month_start = now.strftime("%Y-%m-01")
    one = lambda sql, p=(): conn.execute(sql, p).fetchone()[0]
    latest = "s.id IN (SELECT MAX(id) FROM subscriptions GROUP BY user_id)"
    count = lambda st: one(f"SELECT COUNT(*) FROM subscriptions s WHERE {latest} AND s.status=?", (st,))
    mrr = one("SELECT COALESCE(SUM(COALESCE(s.price_cad_cents, p.price_cad_cents, 0)),0) FROM subscriptions s "
              f"JOIN plans p ON p.code=s.plan_code WHERE {latest} AND s.status='active'")
    churned = one("SELECT COUNT(DISTINCT e.subscription_id) FROM subscription_events e JOIN subscriptions s "
                  "ON s.id=e.subscription_id WHERE e.to_status='canceled' AND e.from_status!='canceled' "
                  "AND s.activated_at IS NOT NULL AND e.created_at>=?", (month_start,))
    new_paying = one(f"SELECT COUNT(*) FROM subscriptions s WHERE {latest} AND s.activated_at>=?", (month_start,))
    active_now = count("active")
    start_paying = max(0, active_now + churned - new_paying)
    # churn base = paid subscriptions at the start of the month + new paid ones this month
    # (so a brand-new business with only this month's customers still gets a meaningful rate)
    churn_base = start_paying + new_paying
    revenue_month = one("SELECT COALESCE(SUM(subtotal_cents),0) FROM invoices WHERE status='paid' AND "
                        "substr(paid_at,1,7)=?", (month,))
    tax_month = one("SELECT COALESCE(SUM(tax_cents),0) FROM invoices WHERE status='paid' AND substr(paid_at,1,7)=?",
                    (month,))
    expenses_rows = one("SELECT COUNT(*) FROM expenses WHERE month=?", (month,))
    expenses_month = one("SELECT COALESCE(SUM(amount_cents),0) FROM expenses WHERE month=?", (month,))
    expenses_source = "expenses table"
    if not expenses_rows and monthly_expenses_cents:
        expenses_month, expenses_source = monthly_expenses_cents, "MONTHLY_EXPENSES_CAD setting"
    plan_mix = rows(conn.execute(
        "SELECT p.name AS plan, p.price_cad_cents, "
        f"SUM(CASE WHEN s.status='active' THEN 1 ELSE 0 END) AS active, "
        f"SUM(CASE WHEN s.status='trialing' THEN 1 ELSE 0 END) AS trialing FROM plans p "
        f"LEFT JOIN subscriptions s ON s.plan_code=p.code AND {latest} GROUP BY p.code "
        "ORDER BY p.price_cad_cents IS NULL, p.price_cad_cents"))
    return {
        "total_customers": one("SELECT COUNT(*) FROM users WHERE role='customer' AND email NOT LIKE '%@deleted.invalid'"),
        "new_customers_this_month": one("SELECT COUNT(*) FROM users WHERE role='customer' AND created_at>=?",
                                        (month_start,)),
        "active_subscriptions": active_now,
        "trialing_subscriptions": count("trialing"),
        "past_due_subscriptions": count("past_due"),
        "paused_subscriptions": count("paused"),
        "canceled_subscriptions": count("canceled"),
        "canceling_at_period_end": one(f"SELECT COUNT(*) FROM subscriptions s WHERE {latest} AND s.status='active' "
                                       "AND s.cancel_at_period_end=1"),
        "mrr_cents": mrr,
        "actual_mrr_cents": mrr,
        "arr_cents": mrr * 12,
        "churned_this_month": churned,
        "churn_rate_pct": round(100 * churned / churn_base, 1) if churn_base else 0.0,
        "revenue_this_month_cents": revenue_month,
        "tax_collected_this_month_cents": tax_month,
        "revenue_all_time_cents": one("SELECT COALESCE(SUM(subtotal_cents),0) FROM invoices WHERE status='paid'"),
        "refunded_cents": one("SELECT COALESCE(SUM(subtotal_cents),0) FROM invoices WHERE status='refunded'"),
        "open_invoices": one("SELECT COUNT(*) FROM invoices WHERE status='open'"),
        "monthly_expenses_cents": expenses_month,
        "expenses_source": expenses_source,
        "estimated_profit_cents": revenue_month - expenses_month,
        "revenue_by_month": revenue_by_month(conn),
        "month": month,
        "websites": one("SELECT COUNT(*) FROM websites"),
        "verified_websites": one("SELECT COUNT(*) FROM websites WHERE verified=1"),
        "scans": one("SELECT COUNT(*) FROM scans"),
        "failed_scans": one("SELECT COUNT(*) FROM scans WHERE status='failed'"),
        "open_issues": one("SELECT COUNT(*) FROM findings WHERE passed=0 AND status='open'"),
        "security_alerts": one(
            "SELECT COUNT(*) FROM findings WHERE passed=0 AND status='open' AND severity IN ('critical','high') "
            "AND scan_id IN (SELECT MAX(id) FROM scans GROUP BY website_id)"),
        "pending_approvals": one("SELECT COUNT(*) FROM approvals WHERE status='pending'"),
        "reports": one("SELECT COUNT(*) FROM reports"),
        "agent_runs": one("SELECT COUNT(*) FROM agent_runs"),
        "plan_mix": plan_mix,
        # Phase 2
        "vulns_active": one("SELECT COUNT(*) FROM vulnerabilities WHERE status IN ('open','in_progress')"),
        "vulns_overdue": one("SELECT COUNT(*) FROM vulnerabilities WHERE status IN ('open','in_progress') "
                             "AND due_date < date('now')"),
        "vulns_verified": one("SELECT COUNT(*) FROM vulnerabilities WHERE status='verified'"),
        "risks_open": one("SELECT COUNT(*) FROM risks WHERE status != 'closed'"),
        "risks_high_critical": one("SELECT COUNT(*) FROM risks WHERE status != 'closed' AND likelihood*impact >= 10"),
        "risk_suggestions_pending": one("SELECT COUNT(*) FROM approvals WHERE action_type='add_risk' AND status='pending'"),
        "email_checks": one("SELECT COUNT(*) FROM email_checks"),
        "email_domains_failing": one(
            "SELECT COUNT(*) FROM email_checks e WHERE e.id IN (SELECT MAX(id) FROM email_checks GROUP BY website_id) "
            "AND e.grade IN ('D','F')"),
        "scheduled_sites": one("SELECT COUNT(*) FROM websites WHERE schedule != 'off'"),
    }


def website_status(conn: sqlite3.Connection, user: dict) -> list[dict]:
    """Latest scan result per website (customers: only their own)."""
    sql = ("SELECT w.id, w.hostname, w.url, w.verified, w.schedule, w.next_scan_at, w.last_scan_at, s.score, s.risk_level, s.status, "
           "s.http_status, s.response_ms, u.email AS owner_email FROM websites w "
           "JOIN users u ON u.id=w.user_id "
           "LEFT JOIN scans s ON s.id = (SELECT MAX(id) FROM scans WHERE website_id = w.id)")
    params: tuple = ()
    if user["role"] != "admin":
        sql += " WHERE w.user_id = ?"
        params = (user["id"],)
    return rows(conn.execute(sql + " ORDER BY w.id DESC", params))


def customer_activity(conn, admin: dict, limit: int = 100) -> list[dict]:
    """Recent subscription/billing events and customer account actions (admin only)."""
    require_admin(admin)
    events = rows(conn.execute(
        "SELECT e.created_at AS ts, u.email, 'subscription.' || e.event AS action, "
        "COALESCE(e.from_plan,'') || ' ' || COALESCE(e.from_status,'') || ' -> ' || COALESCE(e.to_plan,'') || ' ' || "
        "COALESCE(e.to_status,'') || COALESCE(' · ' || e.note, '') AS details "
        "FROM subscription_events e JOIN users u ON u.id=e.user_id ORDER BY e.id DESC LIMIT ?", (limit,)))
    acts = rows(conn.execute(
        "SELECT a.ts, COALESCE(u.email, a.actor_email) AS email, a.action, COALESCE(a.target,'') AS details "
        "FROM audit_log a LEFT JOIN users u ON u.id=a.user_id WHERE (u.role='customer' OR u.id IS NULL) AND "
        "(a.action LIKE 'auth.%' OR a.action LIKE 'account.%' OR a.action LIKE 'checkout.%' OR a.action LIKE 'refund.%' "
        "OR a.action LIKE 'invoice.%' OR a.action='user.register') ORDER BY a.id DESC LIMIT ?", (limit,)))
    return sorted(events + acts, key=lambda r: r["ts"] or "", reverse=True)[:limit]
