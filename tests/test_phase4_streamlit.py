"""Phase 4 Streamlit pages, rendered headlessly and clicked through (simulated payments, no Stripe)."""
import pytest
from streamlit.testing.v1 import AppTest

from shieldflow import accounts, billing
from tests.test_streamlit_app import APP, _login


@pytest.fixture(autouse=True)
def no_stripe(monkeypatch):
    for v in ("STRIPE_SECRET_KEY", "ALLOW_LIVE_PAYMENTS", "TAX_ENABLED"):
        monkeypatch.delenv(v, raising=False)


def _goto(at, label):
    nav = at.sidebar.radio[0]
    nav.set_value(label)
    return at.run()


def _button(at, label):
    return next(b for b in at.button if b.label == label)


def test_billing_page_simulated_checkout_cancel_resume_and_invoice(conn, alice):
    at = AppTest.from_file(APP, default_timeout=30).run()
    at = _login(at, "alice@example.ca", "AlicePass123")
    assert any("Free trial" in i.value for i in at.sidebar.info)
    at = _goto(at, "💳 Billing & Plan")
    assert not at.exception, at.exception
    assert any("Simulated payment (no Stripe key)" in i.value for i in at.info)
    at = _button(at, "💳 Pay with simulated checkout").click().run()
    assert any("Tick the box" in e.value for e in at.error)                  # confirmation required
    next(c for c in at.checkbox if c.key == "simconfirm").check().run()
    at = _button(at, "💳 Pay with simulated checkout").click().run()
    assert not at.exception, at.exception
    assert billing.get_subscription(conn, alice)["status"] == "active"
    assert any(t.value.startswith("SF-") and "paid" in t.value for t in at.text)
    # cancel at period end (confirm tick + reason)
    next(c for c in at.checkbox if "Yes, cancel" in c.label).check()
    at = _button(at, "Confirm cancellation").click().run()
    assert any("will end on" in s.value for s in at.success), [s.value for s in at.success]
    assert billing.get_subscription(conn, alice)["cancel_at_period_end"] == 1
    at = at.run()
    at = _button(at, "↩️ Keep my subscription (undo cancellation)").click().run()
    assert billing.get_subscription(conn, alice)["cancel_at_period_end"] == 0
    # upgrade with proration note
    sel = next(s for s in at.selectbox if s.label == "Plan")
    sel.set_value("business").run()
    at = _button(at, "Change to this plan").click().run()
    assert any("Proration" in s.value for s in at.success)


def test_account_page_profile_export_and_deletion_request(conn, alice):
    at = AppTest.from_file(APP, default_timeout=30).run()
    at = _login(at, "alice@example.ca", "AlicePass123")
    at = _goto(at, "🔑 My Account")
    assert not at.exception, at.exception
    next(s for s in at.selectbox if s.label.startswith("Province")).set_value("NS")
    at = _button(at, "Save profile").click().run()
    assert any("Profile saved" in s.value for s in at.success)
    assert accounts.auth.get_user(conn, alice["id"])["province"] == "NS"
    at = _button(at, "Prepare my data export").click().run()
    assert not at.exception
    assert len(at.get("download_button")) == 1
    assert '"email": "alice@example.ca"' in at.session_state["export_json"]
    next(t for t in at.text_input if t.label == "Type your email address to confirm").input("alice@example.ca")
    at = _button(at, "Request account deletion").click().run()
    assert any("sent for approval" in s.value for s in at.success)


def test_admin_customers_dashboard_and_reset_flow(conn, admin, alice):
    at = AppTest.from_file(APP, default_timeout=30).run()
    at = _login(at, "admin@shieldflow.test", "AdminPass12345")
    at = _goto(at, "📊 Business Dashboard")
    assert not at.exception, at.exception
    labels = {m.label for m in at.metric}
    assert {"Monthly recurring revenue (MRR)", "Annual run-rate (ARR)", "Churn this month",
            "Estimated profit this month"} <= labels
    next(n for n in at.number_input if n.label == "Amount (CA$)").set_value(25.0)
    at = _button(at, "Add expense").click().run()
    assert not at.exception, at.exception
    m = {x.label: x.value for x in at.metric}
    assert m["Estimated profit this month"] == "CA$-25.00" or m["Estimated profit this month"] == "-CA$25.00"
    at = _goto(at, "👥 Customers")
    assert not at.exception, at.exception
    at = _button(at, "🔑 Generate one-time reset code").click().run()
    code = at.code[-1].value
    assert len(code) >= 10
    at = _button(at, "⛔ Suspend account").click().run()
    assert not accounts.auth.get_user(conn, alice["id"])["is_active"]
    at = _button(at, "✅ Reactivate account").click().run()
    assert accounts.auth.get_user(conn, alice["id"])["is_active"]
    # customer uses the code on the login page
    at2 = AppTest.from_file(APP, default_timeout=30).run()
    tab_inputs = [t for t in at2.text_input if t.label in ("Email  ", "One-time reset code",
                                                           "New password (10+ characters, letters and numbers) ")]
    tab_inputs[0].input("alice@example.ca")
    tab_inputs[1].input(code)
    tab_inputs[2].input("ResetPass9999")
    at2 = next(b for b in at2.button if b.label == "Set new password").click().run()
    assert any("Password changed" in s.value for s in at2.success), [e.value for e in at2.error]
    accounts.auth.authenticate(conn, "alice@example.ca", "ResetPass9999")
