import pytest

from shieldflow import audit, auth, websites, workflow
from shieldflow.stats import business_stats
from tests.conftest import PUBLIC_IP, fake_resolver, good_cert

RES = fake_resolver({"shop.example.ca": [PUBLIC_IP], "bob.example.ca": [PUBLIC_IP]})


def test_passwords_are_hashed_with_bcrypt(conn, alice):
    row = conn.execute("SELECT password_hash FROM users WHERE id=?", (alice["id"],)).fetchone()
    assert row["password_hash"].startswith("$2b$") and "AlicePass123" not in row["password_hash"]
    assert "password_hash" not in alice


def test_weak_password_and_bad_email_rejected(conn):
    for pw in ("short1", "onlyletterslong", "1234567890123", "a1" * 40):
        with pytest.raises(auth.AuthError):
            auth.create_user(conn, "x@example.ca", pw)
    with pytest.raises(auth.AuthError):
        auth.create_user(conn, "not-an-email", "GoodPass1234")


def test_duplicate_email_rejected(conn, alice):
    with pytest.raises(auth.AuthError):
        auth.create_user(conn, "ALICE@example.ca", "AnotherPass1")


def test_login_success_and_failure(conn, alice):
    assert auth.authenticate(conn, "alice@example.ca", "AlicePass123")["id"] == alice["id"]
    with pytest.raises(auth.AuthError, match="Wrong email or password"):
        auth.authenticate(conn, "alice@example.ca", "wrongpass123")
    with pytest.raises(auth.AuthError, match="Wrong email or password"):
        auth.authenticate(conn, "nobody@example.ca", "wrongpass123")


def test_login_lockout_after_5_failures(conn, alice):
    for _ in range(5):
        with pytest.raises(auth.AuthError):
            auth.authenticate(conn, "alice@example.ca", "wrongpass123")
    with pytest.raises(auth.AuthError, match="Too many failed attempts"):
        auth.authenticate(conn, "alice@example.ca", "AlicePass123")  # even the right password is blocked


def test_admin_bootstrap_from_env(conn):
    admin = auth.ensure_admin(conn, "admin@shieldflow.test", "AdminPass12345")
    assert admin["role"] == "admin"
    assert auth.ensure_admin(conn, "admin@shieldflow.test", "AdminPass12345")["id"] == admin["id"]  # idempotent


def test_session_tokens(conn, alice):
    token = auth.create_session(conn, alice, "k1")
    assert auth.user_from_token(conn, token, "k1")["id"] == alice["id"]
    assert auth.user_from_token(conn, token, "other-key") is None
    assert auth.user_from_token(conn, "garbage", "k1") is None
    stored = conn.execute("SELECT token_hash FROM sessions").fetchone()[0]
    assert token not in stored
    auth.revoke_session(conn, token, "k1")
    assert auth.user_from_token(conn, token, "k1") is None


def test_website_requires_attestation(conn, alice):
    with pytest.raises(websites.WebsiteError, match="confirm"):
        websites.add_website(conn, alice, "https://shop.example.ca", attested=False, resolver=RES)
    site = websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=RES)
    assert site["attested"] == 1 and site["attested_at"] and "written permission" in site["attestation_text"]


def test_website_rejects_unsafe_url(conn, alice):
    with pytest.raises(websites.WebsiteError):
        websites.add_website(conn, alice, "http://192.168.0.1/", attested=True, resolver=RES)


def test_customers_cannot_see_each_others_data(conn, settings, alice, bob, admin, good_site_fetcher):
    fetcher, _ = good_site_fetcher
    site_a = websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=RES)
    websites.add_website(conn, bob, "https://bob.example.ca", attested=True, resolver=RES)
    scan = workflow.run_scan(conn, alice, site_a["id"], settings, fetcher=fetcher, cert_getter=good_cert)

    assert [s["hostname"] for s in websites.list_websites(conn, bob)] == ["bob.example.ca"]
    with pytest.raises(websites.WebsiteError):
        websites.get_website(conn, bob, site_a["id"])
    with pytest.raises(websites.WebsiteError):
        workflow.run_scan(conn, bob, site_a["id"], settings, fetcher=fetcher, cert_getter=good_cert)
    with pytest.raises(workflow.WorkflowError):
        workflow.get_scan(conn, bob, scan["id"])
    with pytest.raises(workflow.WorkflowError):
        workflow.list_findings(conn, bob, scan["id"])
    with pytest.raises(workflow.WorkflowError):
        workflow.get_report(conn, bob, scan["id"])
    assert workflow.list_scans(conn, bob) == []
    assert workflow.list_agent_runs(conn, bob) == []
    # admin sees everything
    assert len(websites.list_websites(conn, admin)) == 2
    assert workflow.get_scan(conn, admin, scan["id"])["id"] == scan["id"]


def test_only_admin_sees_audit_and_business_stats(conn, alice, admin):
    with pytest.raises(PermissionError):
        audit.list_entries(conn, alice)
    with pytest.raises(PermissionError):
        business_stats(conn, alice)
    actions = [e["action"] for e in audit.list_entries(conn, admin)]
    assert "user.register" in actions


def test_business_stats_in_cad_and_honest_mrr(conn, admin, alice, bob):
    s = business_stats(conn, admin, monthly_expenses_cents=1500)
    assert s["total_customers"] == 2
    assert s["mrr_cents"] == 0                       # both are on free trials: trials are not revenue
    assert s["trialing_subscriptions"] == 2 and "projected_mrr_cents" not in s
    assert s["estimated_profit_cents"] == -1500 and s["expenses_source"] == "MONTHLY_EXPENSES_CAD setting"


def test_change_password(conn, alice):
    token = auth.create_session(conn, alice, "k")
    with pytest.raises(auth.AuthError):
        auth.change_password(conn, alice, "wrong-current1", "NewPassword123")
    with pytest.raises(auth.AuthError):
        auth.change_password(conn, alice, "AlicePass123", "weak")
    auth.change_password(conn, alice, "AlicePass123", "NewPassword123")
    assert auth.authenticate(conn, "alice@example.ca", "NewPassword123")["id"] == alice["id"]
    assert auth.user_from_token(conn, token, "k") is None  # old sessions revoked
