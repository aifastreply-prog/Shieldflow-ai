"""Customer self-service and admin user management (Phase 4).

* Profile (name, company, province for tax), password change (auth.py), data export (JSON, PIPEDA),
  account-deletion REQUEST that an admin approves.
* Admin: list customers, suspend/reactivate, one-time password-reset code shown on screen
  (no email is ever sent), plan-change request that goes to the approval queue.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone

from . import audit, auth, billing, tax
from .db import rows, utcnow
from .plans import LIMITS, subscription, usage

ADMIN_ONLY_APPROVALS = ("plan_change", "refund_request", "account_deletion")
RESET_MINUTES = 60


class AccountError(Exception):
    pass


def update_profile(conn, user: dict, *, full_name: str, company: str, province: str, ip=None) -> dict:
    province = (province or "ON").upper()
    if province not in tax.PROVINCES:
        raise AccountError("Choose a Canadian province or territory.")
    conn.execute("UPDATE users SET full_name=?, company=?, province=? WHERE id=?",
                 (full_name.strip()[:120], company.strip()[:120], province, user["id"]))
    conn.commit()
    audit.log(conn, "account.profile_updated", user=user, ip=ip)
    return auth.get_user(conn, user["id"])


# ---------------- admin user management ----------------

def list_customers(conn, admin: dict) -> list[dict]:
    auth.require_admin(admin)
    out = []
    for u in rows(conn.execute("SELECT * FROM users WHERE role='customer' ORDER BY id DESC")):
        u.pop("password_hash", None)
        sub = subscription(conn, u["id"])
        u["plan"] = sub["plan_code"] if sub else None
        u["subscription_status"] = sub["status"] if sub else None
        u["monthly_price_cents"] = billing.monthly_price(sub) if sub else 0
        u["period_end"] = (sub.get("current_period_end") or sub.get("trial_end")) if sub else None
        u["cancel_at_period_end"] = bool(sub["cancel_at_period_end"]) if sub else False
        u.update({f"used_{k}": v for k, v in usage(conn, u).items()})
        out.append(u)
    return out


def _customer(conn, user_id: int) -> dict:
    row = conn.execute("SELECT * FROM users WHERE id=? AND role='customer'", (user_id,)).fetchone()
    if not row:
        raise AccountError("Customer not found.")
    return auth.public_user(row)


def set_active(conn, admin: dict, user_id: int, active: bool, reason: str = "", ip=None) -> dict:
    auth.require_admin(admin)
    cust = _customer(conn, user_id)
    conn.execute("UPDATE users SET is_active=? WHERE id=?", (1 if active else 0, user_id))
    if not active:
        conn.execute("UPDATE sessions SET revoked=1 WHERE user_id=?", (user_id,))
    conn.commit()
    audit.log(conn, "account.reactivated" if active else "account.suspended", user=admin, target=f"user:{user_id}",
              details={"reason": reason[:300], "email": cust["email"]}, ip=ip)
    return auth.get_user(conn, user_id)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_reset_code(conn, admin: dict, user_id: int, ip=None) -> str:
    """Returns a one-time code (shown once on the admin's screen; give it to the customer yourself)."""
    auth.require_admin(admin)
    cust = _customer(conn, user_id)
    code = secrets.token_urlsafe(9)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    conn.execute("UPDATE password_resets SET used_at=? WHERE user_id=? AND used_at IS NULL", (utcnow(), user_id))
    conn.execute("INSERT INTO password_resets(user_id, token_hash, created_by, created_at, expires_at) VALUES (?,?,?,?,?)",
                 (user_id, _hash(code), admin["id"], now.isoformat(), (now + timedelta(minutes=RESET_MINUTES)).isoformat()))
    conn.commit()
    audit.log(conn, "account.reset_code_created", user=admin, target=f"user:{user_id}",
              details={"email": cust["email"], "expires_minutes": RESET_MINUTES}, ip=ip)
    return code


def reset_password_with_code(conn, email: str, code: str, new_password: str, ip=None) -> None:
    try:
        email = auth.normalize_email(email)
    except auth.AuthError:
        raise AccountError("Invalid or expired code.")
    if auth.login_limiter.is_blocked(f"reset:{email}"):
        raise AccountError("Too many attempts. Wait 15 minutes.")
    row = conn.execute(
        "SELECT r.*, u.email FROM password_resets r JOIN users u ON u.id=r.user_id WHERE r.token_hash=? "
        "AND u.email=? AND r.used_at IS NULL", (_hash((code or "").strip()), email)).fetchone()
    if not row or datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
        auth.login_limiter.hit(f"reset:{email}")
        audit.log(conn, "account.reset_failed", email=email, ip=ip)
        raise AccountError("Invalid or expired code.")
    auth.validate_password(new_password)
    conn.execute("UPDATE users SET password_hash=? WHERE id=?", (auth.hash_password(new_password), row["user_id"]))
    conn.execute("UPDATE password_resets SET used_at=? WHERE id=?", (utcnow(), row["id"]))
    conn.execute("UPDATE sessions SET revoked=1 WHERE user_id=?", (row["user_id"],))
    conn.commit()
    audit.log(conn, "account.password_reset", user=auth.get_user(conn, row["user_id"]), ip=ip)


def request_plan_change(conn, admin: dict, user_id: int, plan_code: str, reason: str,
                        price_cents: int | None = None, ip=None) -> int:
    """Admin plan changes are recorded as a pending approval and only applied when approved."""
    auth.require_admin(admin)
    cust = _customer(conn, user_id)
    if plan_code not in LIMITS:
        raise AccountError("Unknown plan.")
    if plan_code == "enterprise" and (price_cents is None or price_cents <= 0):
        raise AccountError("Enter the agreed Enterprise monthly price (CAD).")
    if not reason.strip():
        raise AccountError("Please give a reason (kept in the approval record).")
    price_txt = f" at CA${price_cents / 100:,.2f}/month" if price_cents else ""
    cur = conn.execute(
        "INSERT INTO approvals(user_id, action_type, description, requested_by_agent, status, created_at, payload) "
        "VALUES (?, 'plan_change', ?, ?, 'pending', ?, ?)",
        (user_id, f"Change {cust['email']} to {plan_code}{price_txt}. Reason: {reason.strip()[:300]}",
         f"Admin {admin['email']}", utcnow(),
         json.dumps({"plan": plan_code, "price_cents": price_cents, "reason": reason.strip()[:300]})))
    conn.commit()
    audit.log(conn, "account.plan_change_requested", user=admin, target=f"user:{user_id}",
              details={"plan": plan_code, "price_cents": price_cents}, ip=ip)
    return cur.lastrowid


def apply_plan_change_approval(conn, approver: dict, approval_row) -> str:
    payload = json.loads(approval_row["payload"] or "{}")
    cust = auth.get_user(conn, approval_row["user_id"])
    sub = subscription(conn, cust["id"])
    if not sub:
        billing.start_trial(conn, cust["id"], payload["plan"])
        conn.commit()
    out = billing.change_plan(conn, cust, payload["plan"], actor=approver, via_admin=True,
                              price_cents=payload.get("price_cents"))
    return out["note"]


# ---------------- export & deletion (PIPEDA) ----------------

def export_data(conn, user: dict) -> dict:
    uid = user["id"]
    q = lambda sql: rows(conn.execute(sql, (uid,)))
    me = auth.get_user(conn, uid)
    return {
        "exported_at": utcnow(), "format": "ShieldFlow AI personal data export v1 (JSON)",
        "profile": me,
        "subscriptions": q("SELECT * FROM subscriptions WHERE user_id=?"),
        "subscription_events": q("SELECT * FROM subscription_events WHERE user_id=?"),
        "invoices": q("SELECT * FROM invoices WHERE user_id=?"),
        "invoice_lines": q("SELECT l.* FROM invoice_lines l JOIN invoices i ON i.id=l.invoice_id WHERE i.user_id=?"),
        "websites": q("SELECT * FROM websites WHERE user_id=?"),
        "scans": q("SELECT * FROM scans WHERE user_id=?"),
        "findings": q("SELECT * FROM findings WHERE user_id=?"),
        "vulnerabilities": q("SELECT * FROM vulnerabilities WHERE user_id=?"),
        "risks": q("SELECT * FROM risks WHERE user_id=?"),
        "email_checks": q("SELECT * FROM email_checks WHERE user_id=?"),
        "approvals": q("SELECT * FROM approvals WHERE user_id=?"),
        "chat_messages": q("SELECT * FROM chat_messages WHERE user_id=?"),
        "threat_matches": q("SELECT * FROM threat_matches WHERE user_id=?"),
        "compliance_controls": q("SELECT * FROM compliance_controls WHERE user_id=?"),
        "cloud_assessments": q("SELECT * FROM cloud_assessments WHERE user_id=?"),
        "cloud_storage_checks": q("SELECT * FROM cloud_storage_checks WHERE user_id=?"),
        "incidents": q("SELECT * FROM incidents WHERE user_id=?"),
        "incident_events": q("SELECT e.* FROM incident_events e JOIN incidents i ON i.id=e.incident_id WHERE i.user_id=?"),
        "report_schedules": q("SELECT * FROM report_schedules WHERE user_id=?"),
        "generated_reports": q("SELECT id, kind, format, title, source, created_at FROM generated_reports WHERE user_id=?"),
        "outbox": q("SELECT * FROM outbox WHERE user_id=?"),
        "audit_log_about_you": q("SELECT ts, action, target, ip FROM audit_log WHERE user_id=?"),
    }


def request_deletion(conn, user: dict, confirm_email: str, ip=None) -> int:
    if user["role"] == "admin":
        raise AccountError("Admin accounts can't be deleted this way.")
    if (confirm_email or "").strip().lower() != user["email"]:
        raise AccountError("Type your email address exactly to confirm.")
    if conn.execute("SELECT 1 FROM approvals WHERE user_id=? AND action_type='account_deletion' AND status='pending'",
                    (user["id"],)).fetchone():
        raise AccountError("A deletion request is already waiting for approval.")
    conn.execute("UPDATE users SET deletion_requested_at=? WHERE id=?", (utcnow(), user["id"]))
    cur = conn.execute(
        "INSERT INTO approvals(user_id, action_type, description, requested_by_agent, status, created_at, payload) "
        "VALUES (?, 'account_deletion', ?, ?, 'pending', ?, ?)",
        (user["id"], f"Delete account {user['email']} and its security data (invoices are kept for tax records).",
         f"Customer {user['email']}", utcnow(), json.dumps({"user_id": user["id"]})))
    conn.commit()
    audit.log(conn, "account.deletion_requested", user=user, ip=ip)
    return cur.lastrowid


def apply_deletion_approval(conn, approver: dict, approval_row) -> str:
    from . import websites
    uid = approval_row["user_id"]
    cust = _customer(conn, uid)
    for w in rows(conn.execute("SELECT id, hostname FROM websites WHERE user_id=?", (uid,))):
        websites.delete_website(conn, approver, w["id"], w["hostname"])
    with conn:
        conn.execute("DELETE FROM risks WHERE user_id=?", (uid,))
        conn.execute("DELETE FROM chat_messages WHERE user_id=?", (uid,))
        conn.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        conn.execute("DELETE FROM password_resets WHERE user_id=?", (uid,))
        conn.execute("DELETE FROM incident_events WHERE incident_id IN (SELECT id FROM incidents WHERE user_id=?)", (uid,))
        for t in ("incidents", "compliance_controls", "cloud_assessments", "cloud_storage_checks", "report_schedules"):
            conn.execute(f"DELETE FROM {t} WHERE user_id=?", (uid,))
        conn.execute("UPDATE outbox SET report_id=NULL WHERE user_id=?", (uid,))
        conn.execute("DELETE FROM generated_reports WHERE user_id=?", (uid,))
        conn.execute("UPDATE subscriptions SET status='canceled', canceled_at=? WHERE user_id=? AND status!='canceled'",
                     (utcnow(), uid))
        conn.execute("UPDATE users SET email=?, full_name=NULL, company=NULL, is_active=0, password_hash=? WHERE id=?",
                     (f"deleted-{uid}@deleted.invalid", auth.hash_password(secrets.token_urlsafe(24) + "a1"), uid))
    audit.log(conn, "account.deleted", user=approver, target=f"user:{uid}",
              details={"former_email_domain": cust["email"].split("@")[-1]})
    return ("account anonymised and security data deleted; invoices kept for tax records. "
            "If they used Stripe, also delete the customer in your Stripe Dashboard.")
