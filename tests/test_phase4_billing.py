"""Phase 4: plans + limits, subscriptions, invoices + tax, payments (Stripe MOCKED, never the real API),
accounts, revenue math, role isolation. No test uses a real Stripe key or touches api.stripe.com."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from shieldflow import accounts, auth, billing, email_security, payments, plans, stats, tax, websites, workflow
from tests.conftest import PUBLIC_IP, fake_resolver

WH_SECRET = "whsec_test_dummy"


@pytest.fixture(autouse=True)
def no_stripe(monkeypatch):
    for v in ("STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET", "ALLOW_LIVE_PAYMENTS", "TAX_ENABLED", "TAX_RATES",
              "TAX_DEFAULT_PROVINCE", "STRIPE_PRICE_STARTER", "STRIPE_PRICE_PROFESSIONAL", "STRIPE_PRICE_BUSINESS"):
        monkeypatch.delenv(v, raising=False)
    import requests

    def boom(*a, **k):
        raise AssertionError("tests must never call the real Stripe API")
    monkeypatch.setattr(requests, "request", boom)


def add_site(conn, user, host="shop.example.ca"):
    return websites.add_website(conn, user, f"https://{host}", attested=True,
                                resolver=fake_resolver({host: [PUBLIC_IP]}))


def sim_pay(conn, user, plan):
    prov = payments.get_provider()
    cs = prov.checkout(conn, user, plan)
    return prov.complete(conn, user, cs["session_id"])


# ---------------- tax ----------------

def test_tax_math_ontario_ns_disabled_rounding_and_override(monkeypatch):
    assert tax.compute(2900, "ON")["tax_cents"] == 0 and "TAX_ENABLED is off" in tax.compute(2900, "ON")["label"]
    monkeypatch.setenv("TAX_ENABLED", "1")
    on = tax.compute(2900, "ON")
    assert on["tax_cents"] == 377 and on["total_cents"] == 3277 and on["rate_bp"] == 1300 and "HST" in on["label"]
    assert tax.compute(7900, "NS")["tax_cents"] == 1106            # 14%
    assert tax.compute(14900, "AB")["tax_cents"] == 745            # 5% GST
    assert tax.compute(50, "ON")["tax_cents"] == 7                 # 6.5 -> 7 (half-up)
    assert tax.compute(2900, None)["province"] == "ON"             # default province
    monkeypatch.setenv("TAX_RATES", "ON=15")
    assert tax.compute(2900, "ON")["tax_cents"] == 435
    assert "30,000" in tax.SMALL_SUPPLIER_NOTE


def test_invoice_totals_and_html(conn, alice, monkeypatch):
    monkeypatch.setenv("TAX_ENABLED", "1")
    sim_pay(conn, alice, "starter")
    inv = billing.list_invoices(conn, alice)[0]
    assert inv["number"].startswith(f"SF-{datetime.now(timezone.utc).year}-") and inv["currency"] == "CAD"
    assert (inv["subtotal_cents"], inv["tax_cents"], inv["total_cents"], inv["status"]) == (2900, 377, 3277, "paid")
    full = billing.get_invoice(conn, alice, inv["id"])
    assert full["lines"][0]["amount_cents"] == 2900
    html = billing.render_invoice_html(full)
    assert "SIMULATED INVOICE" in html and "CA$32.77" in html and "HST" in html
    accounts.update_profile(conn, alice, full_name="Alice", company="Shop", province="NS")
    billing.change_plan(conn, auth.get_user(conn, alice["id"]), "professional")
    pro = billing.list_invoices(conn, alice)[0]
    assert pro["province"] == "NS" and pro["tax_cents"] == round(pro["subtotal_cents"] * 0.14 + 1e-9)


# ---------------- payments: modes and live-key guard ----------------

def test_live_key_guard(monkeypatch):
    assert payments.mode()["provider"] == "simulated" and payments.mode()["label"] == payments.SIMULATED_LABEL
    assert isinstance(payments.get_provider(), payments.SimulatedProvider)
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_live_" + "x" * 20)
    assert payments.mode()["provider"] == "refused" and "ALLOW_LIVE_PAYMENTS" in payments.mode()["warning"]
    with pytest.raises(payments.LiveKeyRefused):
        payments.get_provider()
    monkeypatch.setenv("ALLOW_LIVE_PAYMENTS", "yes")        # only the exact word 'true' unlocks it
    with pytest.raises(payments.LiveKeyRefused):
        payments.get_provider()
    monkeypatch.setenv("ALLOW_LIVE_PAYMENTS", "true")
    m = payments.mode()
    assert m["provider"] == "stripe" and "LIVE" in m["warning"] and "Real cards" in m["warning"] and payments.get_provider().live
    monkeypatch.delenv("ALLOW_LIVE_PAYMENTS")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_" + "x" * 20)
    p = payments.get_provider()
    assert isinstance(p, payments.StripeProvider) and not p.live and p.invoice_provider == "stripe_test"
    monkeypatch.setenv("STRIPE_SECRET_KEY", "not-a-key")
    assert payments.mode()["provider"] == "refused"


def test_live_key_refuses_webhooks_and_api_checkout(conn, alice, monkeypatch):
    from tests.test_api import client, login
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_live_" + "x" * 20)
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", WH_SECRET)
    body = json.dumps({"id": "evt_1", "type": "ping", "data": {"object": {}}}).encode()
    with pytest.raises(payments.LiveKeyRefused):
        payments.handle_webhook(conn, body, payments.sign_for_tests(body, WH_SECRET))
    c = client()
    a = login(c, "alice@example.ca", "AlicePass123")
    r = c.post("/api/billing/checkout", json={"plan": "starter"}, headers=a)
    assert r.status_code == 503 and "ALLOW_LIVE_PAYMENTS" in r.json()["detail"]


# ---------------- webhook signature + idempotency ----------------

def test_signature_verification():
    body = b'{"id":"evt_1"}'
    now = 1_800_000_000
    good = payments.sign_for_tests(body, WH_SECRET, ts=now)
    payments.verify_signature(body, good, WH_SECRET, now=now)
    with pytest.raises(payments.PaymentError, match="mismatch"):
        payments.verify_signature(body + b" ", good, WH_SECRET, now=now)            # tampered body
    with pytest.raises(payments.PaymentError, match="mismatch"):
        payments.verify_signature(body, good, "whsec_other", now=now)               # wrong secret
    with pytest.raises(payments.PaymentError, match="too old"):
        payments.verify_signature(body, good, WH_SECRET, now=now + 301)             # replay
    with pytest.raises(payments.PaymentError, match="not set"):
        payments.verify_signature(body, good, "", now=now)
    with pytest.raises(payments.PaymentError):
        payments.verify_signature(body, "garbage", WH_SECRET, now=now)


def _event(eid, etype, obj):
    return json.dumps({"id": eid, "type": etype, "data": {"object": obj}}).encode()


def test_webhook_flow_idempotent_and_api_endpoint(conn, alice, monkeypatch):
    from tests.test_api import client
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_dummy")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", WH_SECRET)
    monkeypatch.setenv("STRIPE_PRICE_PROFESSIONAL", "price_pro")
    uid = alice["id"]
    end = int((datetime.now(timezone.utc) + timedelta(days=30)).timestamp())
    events = [
        _event("evt_cs", "checkout.session.completed", {"id": "cs_1", "client_reference_id": str(uid),
                                                         "customer": "cus_1", "subscription": "sub_1",
                                                         "metadata": {"plan": "professional"}}),
        _event("evt_sub", "customer.subscription.updated", {
            "id": "sub_1", "customer": "cus_1", "status": "active", "cancel_at_period_end": False,
            "current_period_start": end - 2592000, "current_period_end": end,
            "items": {"data": [{"price": {"id": "price_pro"}}]}}),
        _event("evt_inv", "invoice.paid", {"id": "in_1", "customer": "cus_1", "subscription": "sub_1", "status": "paid",
                                           "amount_paid": 7900, "subtotal": 7900, "tax": 0, "total": 7900,
                                           "lines": {"data": [{"description": "Professional", "amount": 7900}]}}),
    ]
    c = client()
    for ev in events:
        r = c.post("/api/stripe/webhook", content=ev, headers={"Stripe-Signature": payments.sign_for_tests(ev, WH_SECRET)})
        assert r.status_code == 200 and r.json()["status"] == "processed", r.text
    sub = plans.subscription(conn, uid)
    assert (sub["status"], sub["plan_code"], sub["provider"], sub["provider_customer_id"]) == \
        ("active", "professional", "stripe", "cus_1")
    invs = billing.list_invoices(conn, alice)
    assert len(invs) == 1 and invs[0]["provider"] == "stripe_test" and invs[0]["total_cents"] == 7900
    # duplicate delivery: no second invoice
    r = c.post("/api/stripe/webhook", content=events[2],
               headers={"Stripe-Signature": payments.sign_for_tests(events[2], WH_SECRET)})
    assert r.json()["status"] == "duplicate" and len(billing.list_invoices(conn, alice)) == 1
    # bad signature
    assert c.post("/api/stripe/webhook", content=events[0], headers={"Stripe-Signature": "t=1,v1=00"}).status_code == 400
    # payment failure -> past_due -> read-only
    ev = _event("evt_fail", "invoice.payment_failed", {"id": "in_2", "customer": "cus_1", "status": "open",
                                                       "amount_due": 7900, "subtotal": 7900, "total": 7900})
    payments.handle_webhook(conn, ev, payments.sign_for_tests(ev, WH_SECRET))
    assert plans.subscription(conn, uid)["status"] == "past_due"
    with pytest.raises(plans.PlanLimitError):
        add_site(conn, auth.get_user(conn, uid))


def test_webhook_processing_error_allows_retry(conn, alice, monkeypatch):
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", WH_SECRET)
    ev = _event("evt_x", "customer.subscription.updated", {"id": "sub_9", "client_reference_id": str(alice["id"]),
                                                           "status": "active"})
    calls = {"n": 0}
    real = payments.apply_subscription

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("db hiccup")
        return real(*a, **k)
    monkeypatch.setattr(payments, "apply_subscription", flaky)
    with pytest.raises(RuntimeError):
        payments.handle_webhook(conn, ev, payments.sign_for_tests(ev, WH_SECRET))
    assert payments.handle_webhook(conn, ev, payments.sign_for_tests(ev, WH_SECRET))["status"] == "processed"


class FakeStripe:
    """Records calls; answers like the Stripe API would. Never touches the network."""

    def __init__(self, uid):
        self.uid, self.calls = uid, []

    def __call__(self, method, url, key, data):
        assert url.startswith("https://api.stripe.com/v1/") and key.startswith("sk_test_")
        self.calls.append((method, url.split("/v1")[1], data))
        path = url.split("/v1")[1]
        end = int((datetime.now(timezone.utc) + timedelta(days=30)).timestamp())
        if method == "POST" and path == "/checkout/sessions":
            return {"id": "cs_test_1", "url": "https://checkout.stripe.com/c/pay/cs_test_1"}
        if path == "/checkout/sessions/cs_test_1":
            return {"id": "cs_test_1", "status": "complete", "customer": "cus_9", "subscription": "sub_9",
                    "client_reference_id": str(self.uid), "metadata": {"plan": "starter"}}
        if path.startswith("/subscriptions?"):
            return {"data": [{"id": "sub_9", "customer": "cus_9", "status": "active", "current_period_start": end - 2592000,
                              "current_period_end": end, "items": {"data": [{"price": {"id": "price_starter"}}]}}]}
        if path.startswith("/invoices?"):
            return {"data": [{"id": "in_9", "customer": "cus_9", "status": "paid", "amount_paid": 2900, "subtotal": 2900,
                              "total": 2900, "tax": 0, "lines": {"data": [{"description": "Starter", "amount": 2900}]}}]}
        if path == "/billing_portal/sessions":
            return {"url": "https://billing.stripe.com/p/session/test_1"}
        if path.startswith("/subscriptions/sub_9"):
            return {"id": "sub_9", "cancel_at_period_end": data["cancel_at_period_end"] == "true"}
        raise AssertionError(path)


def test_stripe_checkout_sync_portal_and_cancel_mocked(conn, alice, monkeypatch):
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_dummy")
    monkeypatch.setenv("STRIPE_PRICE_STARTER", "price_starter")
    fake = FakeStripe(alice["id"])
    p = payments.get_provider(http=fake)
    with pytest.raises(payments.PaymentError, match="STRIPE_PRICE_BUSINESS"):
        p.checkout(conn, alice, "business")
    out = p.checkout(conn, alice, "starter")
    assert out["url"].startswith("https://checkout.stripe.com/") and fake.calls[-1][2]["line_items[0][price]"] == "price_starter"
    with pytest.raises(payments.PaymentError):
        p.portal(conn, alice)                                   # no Stripe customer until synced
    msg = p.sync(conn, alice)
    assert "1 invoice" in msg
    sub = plans.subscription(conn, alice["id"])
    assert sub["status"] == "active" and sub["provider_customer_id"] == "cus_9"
    assert p.sync(conn, alice).endswith("0 invoice(s) updated.")   # sync is idempotent
    assert len(billing.list_invoices(conn, alice)) == 1
    assert p.portal(conn, alice).startswith("https://billing.stripe.com/")
    with pytest.raises(billing.BillingError, match="Manage billing"):
        billing.change_plan(conn, alice, "professional")          # Stripe subs change plan in the portal
    billing.cancel(conn, alice, billing.CANCEL_REASONS[0], confirm=True, provider=p)
    assert fake.calls[-1][1] == "/subscriptions/sub_9" and fake.calls[-1][2] == {"cancel_at_period_end": "true"}
    billing.resume(conn, alice, provider=p)
    assert fake.calls[-1][2] == {"cancel_at_period_end": "false"}


# ---------------- plan limits ----------------

def test_plan_limits_websites_schedule_scans_email_assistant(conn, settings, alice, admin, monkeypatch):
    add_site(conn, alice, "a.example.ca")
    s2 = add_site(conn, alice, "b.example.ca")
    with pytest.raises(plans.PlanLimitError, match="2 website"):
        add_site(conn, alice, "c.example.ca")
    with pytest.raises(plans.PlanLimitError, match="daily"):
        websites.set_schedule(conn, alice, s2["id"], "daily")
    websites.set_schedule(conn, alice, s2["id"], "weekly")
    # an admin acting on a customer's site is held to the customer's plan
    with pytest.raises(plans.PlanLimitError):
        websites.set_schedule(conn, admin, s2["id"], "daily")
    # email checks per month
    now = datetime.now(timezone.utc).isoformat()
    for _ in range(plans.LIMITS["starter"]["email_checks_per_month"]):
        conn.execute("INSERT INTO email_checks(user_id, website_id, domain, status, checked_at) VALUES (?,?,?,?,?)",
                     (alice["id"], s2["id"], "b.example.ca", "completed", now))
    conn.commit()
    with pytest.raises(plans.PlanLimitError, match="email"):
        email_security.run_email_check(conn, alice, s2["id"], "b.example.ca")
    # assistant per day
    for _ in range(plans.LIMITS["starter"]["assistant_per_day"]):
        conn.execute("INSERT INTO chat_messages(user_id, role, content, created_at) VALUES (?,?,?,?)",
                     (alice["id"], "user", "q", now))
    conn.commit()
    from shieldflow import llm
    from shieldflow.agents import CustomerSupportAgent
    with pytest.raises(llm.LLMRateLimited, match="assistant limit"):
        CustomerSupportAgent(conn, messages_per_hour=10_000).ask(alice, "What is SPF?")
    # scans per day
    for _ in range(plans.LIMITS["starter"]["scans_per_day"]):
        conn.execute("INSERT INTO scans(user_id, website_id, status, started_at) VALUES (?,?,?,?)",
                     (alice["id"], s2["id"], "completed", now))
    conn.commit()
    with pytest.raises(plans.PlanLimitError, match="scan"):
        workflow.run_scan(conn, alice, s2["id"], settings)
    use = plans.usage(conn, alice)
    assert use["websites"] == 2 and use["email_checks_per_month"] == 10
    # upgrade lifts the website limit; admins themselves are unlimited
    billing.change_plan(conn, alice, "professional")
    add_site(conn, alice, "c.example.ca")
    for i in range(3):
        add_site(conn, admin, f"adm{i}.example.ca")


def test_inactive_statuses_are_read_only(conn, alice, admin):
    for status in ("past_due", "paused", "canceled"):
        billing.set_status(conn, admin, alice["id"], status)
        with pytest.raises(plans.PlanLimitError, match="read-only"):
            add_site(conn, alice)
        assert accounts.export_data(conn, alice)["profile"]["email"] == "alice@example.ca"   # export still works
    billing.set_status(conn, admin, alice["id"], "active")
    add_site(conn, alice)


# ---------------- subscriptions ----------------

def test_registration_starts_trial_and_enterprise_needs_admin(conn, alice):
    sub = billing.get_subscription(conn, alice)
    assert sub["status"] == "trialing" and sub["plan_code"] == "starter"
    left = datetime.fromisoformat(sub["trial_end"]) - datetime.now(timezone.utc)
    assert timedelta(days=13) < left <= timedelta(days=14)
    with pytest.raises(auth.AuthError, match="Enterprise"):
        auth.create_user(conn, "ent@example.ca", "EntPassword1", plan_code="enterprise")
    with pytest.raises(payments.PaymentError):
        payments.get_provider().checkout(conn, alice, "enterprise")
    with pytest.raises(billing.BillingError, match="custom quote"):
        billing.change_plan(conn, alice, "enterprise")


def test_simulated_checkout_upgrade_proration_and_downgrade(conn, alice):
    sub = sim_pay(conn, alice, "starter")
    assert sub["status"] == "active" and sub["provider"] == "simulated"
    with pytest.raises(payments.PaymentError, match="already"):
        cs = conn.execute("SELECT id FROM checkout_sessions WHERE user_id=?", (alice["id"],)).fetchone()[0]
        payments.get_provider().complete(conn, alice, cs)
    out = billing.change_plan(conn, alice, "business")
    assert "Proration" in out["note"] and out["subscription"]["plan_code"] == "business"
    pr = billing.list_invoices(conn, alice)[0]
    assert pr["subtotal_cents"] in range(11900, 12001)             # (149 - 29) x ~100% of the period left
    out = billing.change_plan(conn, alice, "starter")
    assert "Downgrade scheduled" in out["note"] and out["subscription"]["plan_code"] == "business"
    assert out["subscription"]["scheduled_plan_code"] == "starter"
    # period end -> downgrade takes effect with a renewal invoice at the new price
    later = datetime.fromisoformat(out["subscription"]["current_period_end"]) + timedelta(minutes=1)
    log = billing.run_lifecycle(conn, later)
    sub = billing.get_subscription(conn, alice)
    assert sub["plan_code"] == "starter" and sub["status"] == "active" and "renewal paid" in log[0]
    assert billing.list_invoices(conn, alice)[0]["subtotal_cents"] == 2900


def test_cancellation_end_of_period_resume_and_trial_cancel(conn, alice, bob, admin):
    sim_pay(conn, alice, "starter")
    with pytest.raises(billing.BillingError, match="confirm"):
        billing.cancel(conn, alice, billing.CANCEL_REASONS[0], confirm=False)
    with pytest.raises(billing.BillingError, match="reason"):
        billing.cancel(conn, alice, "made up", confirm=True)
    out = billing.cancel(conn, alice, "Too expensive", "budget", confirm=True)
    sub = out["subscription"]
    assert sub["status"] == "active" and sub["cancel_at_period_end"] == 1 and "keep full access" in out["message"]
    billing.resume(conn, alice)
    assert billing.get_subscription(conn, alice)["cancel_at_period_end"] == 0
    billing.cancel(conn, alice, "Too expensive", confirm=True)
    end = datetime.fromisoformat(billing.get_subscription(conn, alice)["current_period_end"])
    mine = lambda log: [x for x in log if x.startswith(f"user {alice['id']}:")]
    assert mine(billing.run_lifecycle(conn, end - timedelta(hours=1))) == []
    assert mine(billing.run_lifecycle(conn, end + timedelta(minutes=1))) == [f"user {alice['id']}: canceled at period end"]
    assert billing.get_subscription(conn, alice)["status"] == "canceled"
    assert len(billing.list_invoices(conn, alice)) == 1               # no renewal charge after cancel
    actions = [e["action"] for e in __import__("shieldflow.audit", fromlist=["x"]).list_entries(conn, admin, 200)]
    assert "subscription.cancel" in actions and "subscription.resume" in actions
    events = [e["event"] for e in billing.history(conn, alice)]
    assert {"cancel_requested", "cancel_reverted", "canceled"} <= set(events)
    # trial cancel is immediate
    billing.cancel(conn, bob, "Not using it enough", confirm=True)
    assert billing.get_subscription(conn, bob)["status"] == "canceled"
    assert "Starter" in billing.RETENTION_OFFER


def test_lifecycle_trial_end_and_failed_renewal(conn, alice, bob):
    sub = billing.get_subscription(conn, alice)
    billing.run_lifecycle(conn, datetime.fromisoformat(sub["trial_end"]) + timedelta(seconds=1))
    assert billing.get_subscription(conn, alice)["status"] == "past_due"
    sim_pay(conn, alice, "starter")                                   # paying fixes it
    assert billing.get_subscription(conn, alice)["status"] == "active"
    end = datetime.fromisoformat(billing.get_subscription(conn, alice)["current_period_end"])
    billing.run_lifecycle(conn, end + timedelta(minutes=1), fail_payment_for={alice["id"]})
    assert billing.get_subscription(conn, alice)["status"] == "past_due"
    inv = billing.list_invoices(conn, alice)[0]
    assert inv["status"] == "open"
    with pytest.raises(billing.BillingError):
        billing.pay_open_invoice(conn, bob, inv["id"])                # someone else's invoice
    billing.pay_open_invoice(conn, alice, inv["id"])
    assert billing.get_subscription(conn, alice)["status"] == "active"


# ---------------- revenue math ----------------

def test_mrr_arr_churn_revenue_profit(conn, admin, alice, bob):
    carol = auth.create_user(conn, "carol@example.ca", "CarolPass123", plan_code="professional")
    s = stats.business_stats(conn, admin)
    assert s["mrr_cents"] == 0 and s["trialing_subscriptions"] == 3 and s["revenue_this_month_cents"] == 0
    sim_pay(conn, alice, "starter")
    sim_pay(conn, bob, "business")
    sim_pay(conn, carol, "professional")
    s = stats.business_stats(conn, admin)
    assert s["mrr_cents"] == 2900 + 14900 + 7900 and s["arr_cents"] == 12 * (2900 + 14900 + 7900)
    assert s["active_subscriptions"] == 3 and s["revenue_this_month_cents"] == 2900 + 14900 + 7900
    assert s["new_customers_this_month"] == 3
    billing.cancel(conn, carol, "Too expensive", confirm=True)
    assert stats.business_stats(conn, admin)["canceling_at_period_end"] == 1
    end = datetime.fromisoformat(billing.get_subscription(conn, carol)["current_period_end"])
    billing.set_status(conn, admin, carol["id"], "canceled", "test")  # cancel now (same as reaching period end)
    s = stats.business_stats(conn, admin)
    assert s["mrr_cents"] == 2900 + 14900 and s["churned_this_month"] == 1
    assert s["churn_rate_pct"] == 33.3        # 1 canceled / (0 paying at month start + 3 new this month)
    stats.add_expense(conn, admin, s["month"], "Hosting", 1000, "VPS")
    stats.add_expense(conn, admin, s["month"], "Domain", 500)
    s = stats.business_stats(conn, admin, monthly_expenses_cents=99999)
    assert s["monthly_expenses_cents"] == 1500 and s["expenses_source"] == "expenses table"
    assert s["estimated_profit_cents"] == s["revenue_this_month_cents"] - 1500
    assert sum(r["revenue_cents"] for r in s["revenue_by_month"]) == s["revenue_all_time_cents"]
    with pytest.raises(stats.ExpenseError):
        stats.add_expense(conn, admin, "December", "Hosting", 100)
    with pytest.raises(PermissionError):
        stats.add_expense(conn, alice, s["month"], "Hosting", 100)
    assert "projected_mrr_cents" not in s
    assert any(a["action"].startswith("subscription.") for a in stats.customer_activity(conn, admin))
    del end


# ---------------- accounts ----------------

def test_reset_code_one_time_and_expiry(conn, admin, alice):
    code = accounts.create_reset_code(conn, admin, alice["id"])
    with pytest.raises(PermissionError):
        accounts.create_reset_code(conn, alice, alice["id"])
    with pytest.raises(accounts.AccountError):
        accounts.reset_password_with_code(conn, "alice@example.ca", "wrong", "NewPassword99")
    with pytest.raises(accounts.AccountError):
        accounts.reset_password_with_code(conn, "bob@example.ca", code, "NewPassword99")   # code bound to user
    accounts.reset_password_with_code(conn, "alice@example.ca", code, "NewPassword99")
    auth.authenticate(conn, "alice@example.ca", "NewPassword99")
    with pytest.raises(accounts.AccountError):
        accounts.reset_password_with_code(conn, "alice@example.ca", code, "OtherPassword1")  # one-time
    code2 = accounts.create_reset_code(conn, admin, alice["id"])
    conn.execute("UPDATE password_resets SET expires_at=? WHERE used_at IS NULL",
                 ((datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),))
    conn.commit()
    with pytest.raises(accounts.AccountError, match="expired"):
        accounts.reset_password_with_code(conn, "alice@example.ca", code2, "OtherPassword1")
    stored = conn.execute("SELECT token_hash FROM password_resets").fetchall()
    assert all(code not in r[0] for r in stored)                     # only a hash is stored


def test_suspend_reactivate_and_profile(conn, admin, alice):
    accounts.set_active(conn, admin, alice["id"], False, "chargeback")
    with pytest.raises(auth.AuthError):
        auth.authenticate(conn, "alice@example.ca", "AlicePass123")
    accounts.set_active(conn, admin, alice["id"], True)
    auth.authenticate(conn, "alice@example.ca", "AlicePass123")
    with pytest.raises(accounts.AccountError):
        accounts.update_profile(conn, alice, full_name="A", company="", province="XX")
    assert accounts.update_profile(conn, alice, full_name="Alice B", company="Shop", province="bc")["province"] == "BC"
    with pytest.raises(accounts.AccountError):
        accounts.set_active(conn, admin, admin["id"], False)          # admins aren't customers


def test_admin_plan_change_requires_approval(conn, admin, alice):
    with pytest.raises(accounts.AccountError, match="Enterprise"):
        accounts.request_plan_change(conn, admin, alice["id"], "enterprise", "big client")
    aid = accounts.request_plan_change(conn, admin, alice["id"], "enterprise", "big client", price_cents=49900)
    assert billing.get_subscription(conn, alice)["plan_code"] == "starter"     # nothing until approved
    with pytest.raises(workflow.WorkflowError, match="Only an admin"):
        workflow.decide_approval(conn, alice, aid, "approved")
    workflow.decide_approval(conn, admin, aid, "approved")
    sub = billing.get_subscription(conn, alice)
    assert sub["plan_code"] == "enterprise" and billing.monthly_price(sub) == 49900
    assert plans.limits_for(conn, alice)["websites"] == 100


def test_refund_request_approval_never_moves_money(conn, admin, alice, bob):
    sim_pay(conn, alice, "starter")
    inv = billing.list_invoices(conn, alice)[0]
    with pytest.raises(billing.BillingError):
        billing.request_refund(conn, bob, inv["id"], "not mine")
    aid = billing.request_refund(conn, alice, inv["id"], "charged by mistake")
    with pytest.raises(billing.BillingError, match="already"):
        billing.request_refund(conn, alice, inv["id"], "again")
    with pytest.raises(workflow.WorkflowError):
        workflow.decide_approval(conn, alice, aid, "approved")
    workflow.decide_approval(conn, admin, aid, "approved")
    inv = billing.get_invoice(conn, alice, inv["id"])
    assert inv["status"] == "refunded" and "no real money" in inv["notes"]
    assert stats.business_stats(conn, admin)["refunded_cents"] == inv["total_cents"]


def test_export_and_deletion_via_approval(conn, admin, alice, bob):
    add_site(conn, alice)
    sim_pay(conn, alice, "starter")
    data = accounts.export_data(conn, alice)
    assert data["profile"]["email"] == "alice@example.ca" and len(data["websites"]) == 1 and len(data["invoices"]) == 1
    assert "password_hash" not in json.dumps(data) and "bob@example.ca" not in json.dumps(data)
    with pytest.raises(accounts.AccountError, match="exactly"):
        accounts.request_deletion(conn, alice, "wrong@example.ca")
    aid = accounts.request_deletion(conn, alice, "alice@example.ca")
    assert auth.get_user(conn, alice["id"])["email"] == "alice@example.ca"      # nothing deleted yet
    with pytest.raises(workflow.WorkflowError):
        workflow.decide_approval(conn, alice, aid, "approved")
    workflow.decide_approval(conn, admin, aid, "approved")
    gone = auth.get_user(conn, alice["id"])
    assert gone["email"].endswith("@deleted.invalid") and not gone["is_active"]
    assert conn.execute("SELECT COUNT(*) FROM websites WHERE user_id=?", (alice["id"],)).fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM invoices WHERE user_id=?", (alice["id"],)).fetchone()[0] == 1   # tax records
    assert billing.get_subscription(conn, gone)["status"] == "canceled"
    with pytest.raises(auth.AuthError):
        auth.authenticate(conn, "alice@example.ca", "AlicePass123")
    assert stats.business_stats(conn, admin)["total_customers"] == 1


# ---------------- renewal reminder drafts ----------------

def test_renewal_reminders_are_drafts_with_price_and_tax(conn, admin, alice, monkeypatch):
    from shieldflow.agents.automation import draft_renewal_reminders
    monkeypatch.setenv("TAX_ENABLED", "1")
    sim_pay(conn, alice, "starter")
    conn.execute("UPDATE subscriptions SET current_period_end=? WHERE user_id=?",
                 ((datetime.now(timezone.utc) + timedelta(days=3)).isoformat(), alice["id"]))
    conn.commit()
    out = draft_renewal_reminders(conn, admin)
    assert out["drafts"] == 1
    d = next(a for a in workflow.list_approvals(conn, admin) if a["action_type"] == "email_draft")
    p = json.loads(d["payload"])
    assert d["status"] == "pending" and p["to"] == "alice@example.ca" and "renews" in p["body"]
    assert "CA$29.00/month" in p["body"] and "CA$32.77" in p["body"] and p["amount_cents"] == 3277


# ---------------- API: roles + flows ----------------

def test_phase4_api_flow_and_role_isolation(conn, admin, alice, bob):
    from tests.test_api import client, login
    c = client()
    a = login(c, "alice@example.ca", "AlicePass123")
    b = login(c, "bob@example.ca", "BobPassword1")
    adm = login(c, "admin@shieldflow.test", "AdminPass12345")
    assert c.post("/api/auth/register", json={"email": "e@example.ca", "password": "EntPassword1",
                                              "plan": "enterprise"}).status_code == 422
    sub = c.get("/api/billing/subscription", headers=a).json()
    assert sub["payments"]["label"] == payments.SIMULATED_LABEL and sub["subscription"]["status"] == "trialing"
    cs = c.post("/api/billing/checkout", json={"plan": "professional"}, headers=a).json()
    assert cs["simulated"] is True
    assert c.post(f"/api/billing/checkout/{cs['session_id']}/simulate-pay", headers=b).status_code == 400
    r = c.post(f"/api/billing/checkout/{cs['session_id']}/simulate-pay", headers=a)
    assert r.status_code == 200 and r.json()["subscription"]["status"] == "active"
    invs = c.get("/api/billing/invoices", headers=a).json()
    assert len(invs) == 1 and c.get("/api/billing/invoices", headers=b).json() == []
    iid = invs[0]["id"]
    assert c.get(f"/api/billing/invoices/{iid}/html", headers=b).status_code == 404
    assert "SIMULATED" in c.get(f"/api/billing/invoices/{iid}/html", headers=a).text
    assert c.post(f"/api/billing/invoices/{iid}/refund-request", json={"reason": "x"}, headers=b).status_code in (404, 422)
    rr = c.post(f"/api/billing/invoices/{iid}/refund-request", json={"reason": "mistake"}, headers=a)
    assert rr.status_code == 201
    assert c.post(f"/api/approvals/{rr.json()['approval_id']}/decision", json={"decision": "approved"},
                  headers=a).status_code == 403
    assert c.post("/api/billing/change-plan", json={"plan": "starter"}, headers=a).json()["note"].startswith("Downgrade")
    r = c.post("/api/billing/cancel", json={"reason": "Too expensive", "confirm": True}, headers=a)
    assert r.status_code == 200 and "retention_offer" in r.json()
    assert c.post("/api/billing/resume", headers=a).status_code == 200
    assert c.post("/api/billing/cancel", json={"reason": "Too expensive", "confirm": False}, headers=a).status_code == 400
    assert c.post("/api/billing/portal", headers=a).status_code == 400              # simulated: no portal
    assert "Nothing to sync" in c.post("/api/billing/sync", headers=a).json()["result"]
    # plan limit -> 402
    for host in ("a.example.ca", "b.example.ca"):
        add_site(conn, bob, host)
    # profile / export / delete request
    assert c.patch("/api/me/profile", json={"full_name": "Alice", "province": "QC"}, headers=a).json()["province"] == "QC"
    exp = c.get("/api/me/export", headers=a).json()
    assert exp["profile"]["email"] == "alice@example.ca" and len(exp["invoices"]) == 1
    assert c.post("/api/me/delete-request", json={"confirm_email": "nope"}, headers=a).status_code == 400
    # admin-only endpoints
    for method, path in (("get", "/api/admin/revenue"), ("get", "/api/admin/expenses"), ("get", "/api/admin/activity"),
                         ("post", "/api/admin/billing/run-lifecycle"), ("get", "/api/admin/customers")):
        assert getattr(c, method)(path, headers=a).status_code == 403
    for path in ("suspend", "reactivate", "reset-code", "pause", "resume"):
        assert c.post(f"/api/admin/users/{bob['id']}/{path}", json={}, headers=a).status_code == 403
    assert c.post(f"/api/admin/users/{bob['id']}/plan-change-request", json={"plan": "starter", "reason": "x"},
                  headers=a).status_code == 403
    rev = c.get("/api/admin/revenue", headers=adm).json()
    assert rev["mrr_cents"] == 2900 * 0 + 7900 and rev["active_subscriptions"] == 1
    assert c.post("/api/admin/expenses", json={"month": rev["month"], "category": "Hosting", "amount_cad": 12.5},
                  headers=adm).status_code == 201
    assert c.get("/api/admin/expenses", headers=adm).json()[0]["amount_cents"] == 1250
    assert c.get("/api/admin/revenue", headers=adm).json()["monthly_expenses_cents"] == 1250
    # admin reset code -> customer resets password via API
    code = c.post(f"/api/admin/users/{bob['id']}/reset-code", headers=adm).json()["code"]
    assert c.post("/api/auth/reset-password", json={"email": "bob@example.ca", "code": code,
                                                    "new_password": "BobNewPass99"}).status_code == 200
    assert c.get("/api/me", headers=b).status_code == 401                           # old sessions revoked
    b = login(c, "bob@example.ca", "BobNewPass99")
    r = c.post("/api/websites", json={"url": "https://c.example.ca", "attest_ownership": True}, headers=b)
    assert r.status_code in (400, 201)       # business allows 25; DNS on the box may refuse the name -> 400, never 402
    assert c.post(f"/api/admin/users/{bob['id']}/suspend", json={"reason": "test"}, headers=adm).status_code == 200
    assert c.get("/api/me", headers=b).status_code == 401
    pc = c.post(f"/api/admin/users/{bob['id']}/plan-change-request", json={"plan": "enterprise", "reason": "deal",
                                                                             "price_cad": 499}, headers=adm)
    assert pc.status_code == 201
    assert c.post(f"/api/approvals/{pc.json()['approval_id']}/decision", json={"decision": "approved"},
                  headers=adm).status_code == 200
    assert billing.monthly_price(plans.subscription(conn, bob["id"])) == 49900


def test_plan_limit_returns_402_via_api(conn, alice, monkeypatch):
    from tests.test_api import client, login
    add_site(conn, alice, "a.example.ca")
    add_site(conn, alice, "b.example.ca")
    c = client()
    a = login(c, "alice@example.ca", "AlicePass123")
    r = c.post("/api/websites", json={"url": "https://c.example.ca", "attest_ownership": True}, headers=a)
    assert r.status_code == 402 and "Starter plan allows 2" in r.json()["detail"]
    site = c.get("/api/websites", headers=a).json()[0]
    r = c.put(f"/api/websites/{site['id']}/schedule", json={"schedule": "daily"}, headers=a)
    assert r.status_code == 402
