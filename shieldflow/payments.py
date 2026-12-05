"""Payment providers: Simulated (no key) and Stripe (TEST mode by default).

* No STRIPE_SECRET_KEY -> "Simulated payment (no Stripe key)": the whole flow works and every invoice
  says it is simulated. No money moves.
* sk_test_... -> Stripe Checkout + Customer Portal + webhook (signature-verified, idempotent) +
  "Sync from Stripe" (for hosts like Streamlit Community Cloud that cannot receive webhooks).
* sk_live_... -> REFUSED unless ALLOW_LIVE_PAYMENTS=true is set explicitly (default false).
ShieldFlow never issues refunds or moves money itself.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone

from . import audit, billing
from .db import utcnow
from .plans import subscription

SIMULATED_LABEL = "Simulated payment (no Stripe key)"
STRIPE_API = "https://api.stripe.com/v1"
STATUS_MAP = {"trialing": "trialing", "active": "active", "past_due": "past_due", "unpaid": "past_due",
              "canceled": "canceled", "incomplete_expired": "canceled", "paused": "paused", "incomplete": "past_due"}


class PaymentError(Exception):
    pass


class LiveKeyRefused(PaymentError):
    pass


def _live_allowed() -> bool:
    return os.environ.get("ALLOW_LIVE_PAYMENTS", "false").strip().lower() == "true"


def mode() -> dict:
    """What the billing page should show. Never raises."""
    key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
    if not key:
        return {"provider": "simulated", "label": SIMULATED_LABEL, "ok": True, "warning": ""}
    if key.startswith(("sk_live_", "rk_live_")):
        if _live_allowed():
            return {"provider": "stripe", "label": "Stripe LIVE mode - REAL MONEY", "ok": True,
                    "warning": "⚠️ LIVE payments are enabled (ALLOW_LIVE_PAYMENTS=true). Real cards will be charged."}
        return {"provider": "refused", "label": "Billing disabled", "ok": False,
                "warning": "A LIVE Stripe key is set but ALLOW_LIVE_PAYMENTS is not 'true'. Billing is refused. "
                           "Use a test key (sk_test_...)."}
    if key.startswith(("sk_test_", "rk_test_")):
        return {"provider": "stripe", "label": "Stripe TEST mode (no real money)", "ok": True, "warning": ""}
    return {"provider": "refused", "label": "Billing disabled", "ok": False,
            "warning": "STRIPE_SECRET_KEY does not look like a Stripe secret key."}


def get_provider(http=None):
    m = mode()
    if m["provider"] == "simulated":
        return SimulatedProvider()
    if not m["ok"]:
        raise LiveKeyRefused(m["warning"])
    key = os.environ["STRIPE_SECRET_KEY"].strip()
    return StripeProvider(key, http=http)


def price_ids() -> dict:
    return {p: os.environ.get(f"STRIPE_PRICE_{p.upper()}", "").strip() for p in billing.SELF_SERVICE_PLANS}


def _base_url() -> str:
    return os.environ.get("APP_BASE_URL", "http://localhost:8501").rstrip("/")


# ---------------- simulated ----------------

class SimulatedProvider:
    name = "simulated"
    label = SIMULATED_LABEL

    def checkout(self, conn, user: dict, plan_code: str) -> dict:
        if plan_code not in billing.SELF_SERVICE_PLANS:
            raise PaymentError("Enterprise is a custom quote - contact us.")
        sid = "sim_cs_" + secrets.token_hex(8)
        conn.execute("INSERT INTO checkout_sessions(id, user_id, plan_code, provider, status, created_at) "
                     "VALUES (?,?,?, 'simulated', 'open', ?)", (sid, user["id"], plan_code, utcnow()))
        conn.commit()
        audit.log(conn, "checkout.started", user=user, details={"plan": plan_code, "provider": "simulated"})
        return {"session_id": sid, "url": None, "simulated": True}

    def complete(self, conn, user: dict, session_id: str) -> dict:
        row = conn.execute("SELECT * FROM checkout_sessions WHERE id=? AND provider='simulated'", (session_id,)).fetchone()
        if not row or row["user_id"] != user["id"]:
            raise PaymentError("Checkout session not found.")
        if row["status"] != "open":
            raise PaymentError("This checkout was already completed.")
        conn.execute("UPDATE checkout_sessions SET status='completed', completed_at=? WHERE id=?", (utcnow(), session_id))
        conn.commit()
        return billing.activate_paid(conn, user["id"], row["plan_code"], provider="simulated", actor=user)

    def portal(self, conn, user):
        raise PaymentError("No Stripe portal in simulated mode - manage your plan on this page.")

    def sync(self, conn, user) -> str:
        return "Nothing to sync: payments are simulated (no Stripe key)."

    def set_cancel_at_period_end(self, sub, flag):
        return None


# ---------------- stripe (test mode) ----------------

def _requests_http(method: str, url: str, key: str, data: dict | None) -> dict:
    import requests
    r = requests.request(method, url, auth=(key, ""), data=data, timeout=20)
    try:
        body = r.json()
    except ValueError:
        body = {}
    if r.status_code >= 400:
        raise PaymentError(f"Stripe error {r.status_code}: {(body.get('error') or {}).get('message', '')[:200]}")
    return body


class StripeProvider:
    name = "stripe"

    def __init__(self, key: str, http=None):
        self.key = key
        self.live = key.startswith(("sk_live_", "rk_live_"))
        self.invoice_provider = "stripe_live" if self.live else "stripe_test"
        self.http = http or _requests_http

    def _call(self, method, path, data=None):
        return self.http(method, f"{STRIPE_API}{path}", self.key, data)

    def checkout(self, conn, user: dict, plan_code: str) -> dict:
        price = price_ids().get(plan_code)
        if not price:
            raise PaymentError(f"Set STRIPE_PRICE_{plan_code.upper()} (a CAD monthly price id from your Stripe test "
                               "dashboard) first.")
        sub = subscription(conn, user["id"])
        data = {"mode": "subscription", "line_items[0][price]": price, "line_items[0][quantity]": "1",
                "client_reference_id": str(user["id"]), "metadata[shieldflow_user_id]": str(user["id"]),
                "metadata[plan]": plan_code, "subscription_data[metadata][shieldflow_user_id]": str(user["id"]),
                "success_url": f"{_base_url()}/?checkout=success", "cancel_url": f"{_base_url()}/?checkout=cancel"}
        if sub and sub.get("provider_customer_id"):
            data["customer"] = sub["provider_customer_id"]
        else:
            data["customer_email"] = user["email"]
        s = self._call("POST", "/checkout/sessions", data)
        conn.execute("INSERT INTO checkout_sessions(id, user_id, plan_code, provider, status, url, created_at) "
                     "VALUES (?,?,?, 'stripe', 'open', ?, ?)", (s["id"], user["id"], plan_code, s.get("url"), utcnow()))
        conn.commit()
        audit.log(conn, "checkout.started", user=user, details={"plan": plan_code, "provider": self.invoice_provider})
        return {"session_id": s["id"], "url": s.get("url"), "simulated": False}

    def portal(self, conn, user: dict) -> str:
        sub = subscription(conn, user["id"])
        if not sub or not sub.get("provider_customer_id"):
            raise PaymentError("No Stripe customer yet - complete a checkout first (then press Sync).")
        s = self._call("POST", "/billing_portal/sessions",
                       {"customer": sub["provider_customer_id"], "return_url": f"{_base_url()}/"})
        return s["url"]

    def set_cancel_at_period_end(self, sub: dict, flag: bool) -> None:
        if sub.get("provider_subscription_id"):
            self._call("POST", f"/subscriptions/{sub['provider_subscription_id']}",
                       {"cancel_at_period_end": "true" if flag else "false"})

    def sync(self, conn, user: dict) -> str:
        """Pull the latest subscription + invoices from Stripe (fallback when webhooks can't reach the app)."""
        sub = subscription(conn, user["id"])
        cust = sub.get("provider_customer_id") if sub else None
        for cs in conn.execute("SELECT * FROM checkout_sessions WHERE user_id=? AND provider='stripe' AND status='open' "
                               "ORDER BY created_at DESC LIMIT 5", (user["id"],)).fetchall():
            s = self._call("GET", f"/checkout/sessions/{cs['id']}")
            if s.get("status") == "complete":
                apply_checkout_completed(conn, s)
                cust = s.get("customer") or cust
        if not cust:
            return "No completed Stripe checkout found yet."
        subs = self._call("GET", f"/subscriptions?customer={cust}&status=all&limit=1").get("data", [])
        if subs:
            apply_subscription(conn, subs[0], self)
        invs = self._call("GET", f"/invoices?customer={cust}&limit=24").get("data", [])
        n = sum(1 for inv in invs if apply_invoice(conn, inv, self))
        audit.log(conn, "billing.sync", user=user, details={"subscriptions": len(subs), "invoices_new_or_updated": n})
        return f"Synced from Stripe: subscription {'found' if subs else 'not found'}, {n} invoice(s) updated."


# ---------------- applying Stripe objects (used by webhook AND sync) ----------------

def _plan_for_price(price_id: str | None) -> str | None:
    for plan, pid in price_ids().items():
        if pid and pid == price_id:
            return plan
    return None


def _user_for(conn, obj: dict) -> int | None:
    meta = obj.get("metadata") or {}
    for v in (obj.get("client_reference_id"), meta.get("shieldflow_user_id")):
        if v and str(v).isdigit() and conn.execute("SELECT 1 FROM users WHERE id=?", (int(v),)).fetchone():
            return int(v)
    for col, val in (("provider_subscription_id", obj.get("subscription") if isinstance(obj.get("subscription"), str) else None),
                     ("provider_subscription_id", obj.get("id") if str(obj.get("id", "")).startswith("sub_") else None),
                     ("provider_customer_id", obj.get("customer"))):
        if val:
            row = conn.execute(f"SELECT user_id FROM subscriptions WHERE {col}=? ORDER BY id DESC LIMIT 1", (val,)).fetchone()
            if row:
                return row[0]
    return None


def _ts(v) -> str | None:
    return datetime.fromtimestamp(int(v), timezone.utc).replace(microsecond=0).isoformat() if v else None


def apply_checkout_completed(conn, s: dict) -> str:
    uid = _user_for(conn, s)
    if not uid:
        return "ignored: unknown user"
    sub = subscription(conn, uid)
    conn.execute("UPDATE checkout_sessions SET status='completed', completed_at=? WHERE id=?", (utcnow(), s.get("id")))
    plan = (s.get("metadata") or {}).get("plan") or (sub["plan_code"] if sub else "starter")
    if sub:
        billing._update(conn, sub["id"], provider="stripe", provider_customer_id=s.get("customer"),
                        provider_subscription_id=s.get("subscription"), plan_code=plan)
        conn.commit()
    else:
        billing.start_trial(conn, uid, plan)
    return f"linked user {uid} to Stripe customer"


def apply_subscription(conn, obj: dict, provider=None) -> str:
    uid = _user_for(conn, obj)
    if not uid:
        return "ignored: unknown subscription"
    sub = subscription(conn, uid)
    status = STATUS_MAP.get(obj.get("status"), sub["status"])
    items = (obj.get("items") or {}).get("data") or []
    plan = _plan_for_price(((items[0].get("price") or {}).get("id")) if items else None) or sub["plan_code"]
    if status != sub["status"] or plan != sub["plan_code"]:
        billing._event(conn, sub, None, "stripe_update", to_status=status, to_plan=plan)
    period_start = obj.get("current_period_start") or (items[0].get("current_period_start") if items else None)
    period_end = obj.get("current_period_end") or (items[0].get("current_period_end") if items else None)
    billing._update(conn, sub["id"], status=status, plan_code=plan, provider="stripe",
                    provider_subscription_id=obj.get("id"), provider_customer_id=obj.get("customer"),
                    current_period_start=_ts(period_start), current_period_end=_ts(period_end),
                    cancel_at_period_end=1 if obj.get("cancel_at_period_end") else 0,
                    canceled_at=_ts(obj.get("canceled_at")),
                    activated_at=sub.get("activated_at") or (utcnow() if status == "active" else None))
    conn.commit()
    return f"user {uid}: status {status}, plan {plan}"


def apply_invoice(conn, obj: dict, provider=None, failed: bool = False) -> bool:
    uid = _user_for(conn, obj)
    if not uid:
        return False
    sub = subscription(conn, uid)
    status = {"paid": "paid", "open": "open", "void": "void", "uncollectible": "uncollectible"}.get(obj.get("status"), "open")
    if failed:
        status = "open"
    existing = conn.execute("SELECT id, status FROM invoices WHERE provider_invoice_id=?", (obj.get("id"),)).fetchone()
    if existing:
        if existing["status"] == status:
            return False
        conn.execute("UPDATE invoices SET status=?, paid_at=? WHERE id=?",
                     (status, utcnow() if status == "paid" else None, existing["id"]))
        conn.commit()
        return True
    if status == "paid" and not obj.get("amount_paid") and not obj.get("total"):
        return False
    lines = [((l.get("description") or "Stripe line item"), int(l.get("amount") or 0))
             for l in ((obj.get("lines") or {}).get("data") or [])] or [("ShieldFlow AI subscription",
                                                                         int(obj.get("subtotal") or 0))]
    tax_cents = int(obj.get("tax") or 0)
    user = conn.execute("SELECT province FROM users WHERE id=?", (uid,)).fetchone()
    tax_info = {"tax_cents": tax_cents, "rate_bp": 0, "province": user["province"] if user else None,
                "label": "Tax (calculated by Stripe)" if tax_cents else "No tax charged by Stripe"}
    prov = getattr(provider, "invoice_provider", "stripe_test")
    billing.create_invoice(conn, uid, sub["id"] if sub else None, lines, provider=prov, status=status,
                           period=(_ts(obj.get("period_start")), _ts(obj.get("period_end"))),
                           provider_invoice_id=obj.get("id"), tax_override=tax_info,
                           notes="Stripe TEST mode - no real money." if prov == "stripe_test" else "")
    if failed and sub and sub["status"] == "active":
        billing.set_status(conn, None, uid, "past_due", "Stripe: invoice payment failed")
    return True


# ---------------- webhook ----------------

def verify_signature(payload: bytes, sig_header: str, secret: str, tolerance: int = 300,
                     now: float | None = None) -> None:
    """Stripe scheme: header 't=<ts>,v1=<hex hmac-sha256 of '<ts>.<payload>'>'. Raises PaymentError."""
    if not secret:
        raise PaymentError("STRIPE_WEBHOOK_SECRET is not set.")
    parts = {}
    for item in (sig_header or "").split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            parts.setdefault(k.strip(), []).append(v.strip())
    try:
        ts = int(parts.get("t", [""])[0])
    except ValueError:
        raise PaymentError("Bad signature header.")
    expected = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, sig) for sig in parts.get("v1", [])):
        raise PaymentError("Signature mismatch.")
    if abs((now or time.time()) - ts) > tolerance:
        raise PaymentError("Signature timestamp too old.")


def handle_webhook(conn: sqlite3.Connection, payload: bytes, sig_header: str, *, now: float | None = None) -> dict:
    if mode()["provider"] == "refused":
        raise LiveKeyRefused(mode()["warning"])
    verify_signature(payload, sig_header, os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip(), now=now)
    event = json.loads(payload)
    eid, etype = event.get("id"), event.get("type", "")
    obj = (event.get("data") or {}).get("object") or {}
    try:
        conn.execute("INSERT INTO webhook_events(provider, event_id, type, received_at) VALUES ('stripe', ?, ?, ?)",
                     (eid, etype, utcnow()))
        conn.commit()
    except sqlite3.IntegrityError:
        return {"status": "duplicate", "event_id": eid}      # idempotent: already processed
    m = mode()
    provider = StripeProvider(os.environ.get("STRIPE_SECRET_KEY", "sk_test_unset")) if m["provider"] == "stripe" else None
    try:
        if etype == "checkout.session.completed":
            result = apply_checkout_completed(conn, obj)
        elif etype.startswith("customer.subscription."):
            result = apply_subscription(conn, obj, provider)
        elif etype in ("invoice.paid", "invoice.payment_succeeded", "invoice.finalized"):
            result = "invoice recorded" if apply_invoice(conn, obj, provider) else "invoice unchanged"
        elif etype == "invoice.payment_failed":
            result = "payment failure recorded" if apply_invoice(conn, obj, provider, failed=True) else "invoice unchanged"
        else:
            result = "ignored"
    except Exception:
        # forget the event so Stripe's automatic retry can process it again
        conn.rollback()
        conn.execute("DELETE FROM webhook_events WHERE event_id=?", (eid,))
        conn.commit()
        raise
    conn.execute("UPDATE webhook_events SET result=? WHERE event_id=?", (result, eid))
    conn.commit()
    audit.log(conn, "stripe.webhook", details={"event": eid, "type": etype, "result": result})
    return {"status": "processed", "event_id": eid, "result": result}


def sign_for_tests(payload: bytes, secret: str, ts: int | None = None) -> str:
    ts = ts or int(time.time())
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"
