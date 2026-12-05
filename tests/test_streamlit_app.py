"""Renders the real Streamlit app headlessly (streamlit.testing) and clicks through it."""
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app.py")


def _login(at, email, pw):
    at.text_input[0].input(email)
    at.text_input[1].input(pw)
    at.button[0].click()
    return at.run()


def test_login_page_renders():
    at = AppTest.from_file(APP, default_timeout=30).run()
    assert not at.exception
    assert any("ShieldFlow" in m.value for m in at.markdown)


def test_admin_can_open_every_page_and_modules():
    at = AppTest.from_file(APP, default_timeout=30).run()
    at = _login(at, "admin@shieldflow.test", "AdminPass12345")
    assert not at.exception, at.exception
    nav = at.sidebar.radio[0]
    for option in nav.options:
        nav.set_value(option)
        at = at.run()
        assert not at.exception, (option, at.exception)
        nav = at.sidebar.radio[0]
    sel = at.sidebar.selectbox[0]
    for name in sel.options[1:]:
        sel.set_value(name)
        at = at.run()
        assert not at.exception, name
        sel = at.sidebar.selectbox[0]
    sel.set_value("Incident Management")   # Phase 5: now a working module
    at = at.run()
    assert not at.exception
    assert any("Incident Management" in m.value for m in at.markdown)
    assert not any("Coming soon (planned" in i.value for i in at.info)


def test_wrong_password_shows_error():
    at = AppTest.from_file(APP, default_timeout=30).run()
    at = _login(at, "admin@shieldflow.test", "WrongPassword1")
    assert any("Wrong email or password" in e.value for e in at.error)


def test_pages_render_with_real_data_and_approval_click(conn, settings, alice):
    from shieldflow import websites, workflow
    from shieldflow.scanner import SafeFetcher
    from tests.conftest import PUBLIC_IP, FakeTransport, fake_resolver, good_cert, resp

    res = fake_resolver({"shop.example.ca": [PUBLIC_IP]})
    site = websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=res)
    fetcher = SafeFetcher(resolver=res, transport=FakeTransport({
        "https://shop.example.ca/": resp(200, [("Server", "<script>alert(1)</script>/1.0"), ("Set-Cookie", "sid=1")]),
        "http://shop.example.ca/": resp(200, [])}))
    workflow.run_scan(conn, alice, site["id"], settings, fetcher=fetcher, cert_getter=good_cert)
    for a in workflow.list_approvals(conn, alice):   # Phase 3 automation proposals: decide them up front
        if a["action_type"] in ("follow_up_task", "enable_schedule"):
            workflow.decide_approval(conn, alice, a["id"], "approved" if a["action_type"] == "follow_up_task" else "rejected")
    pending_before = len(workflow.list_approvals(conn, alice))
    from shieldflow import email_security, risk
    from tests.test_email_security import STRONG, dns
    email_security.run_email_check(conn, alice, site["id"], "shop.example.ca", lookup=dns(STRONG))
    risk.create_risk(conn, alice, "Phishing", likelihood=4, impact=4)
    websites.set_schedule(conn, alice, site["id"], "weekly")

    at = AppTest.from_file(APP, default_timeout=30).run()
    at = _login(at, "alice@example.ca", "AlicePass123")
    nav = at.sidebar.radio[0]
    assert "📊 Business Dashboard" not in nav.options and "📜 Audit Log" not in nav.options  # customer view
    for option in nav.options:
        nav.set_value(option)
        at = at.run()
        assert not at.exception, (option, at.exception)
        if option == "🔍 Scans & Findings":
            html = "".join(m.value for m in at.markdown)
            assert "&lt;script&gt;" in html and "<script>alert" not in html  # website text is escaped
        nav = at.sidebar.radio[0]
    nav.set_value("✅ Approvals")
    at = at.run()
    approve = next(b for b in at.button if b.label.startswith("✅ Approve"))
    approve.click()
    at = at.run()
    assert not at.exception
    assert len(workflow.list_approvals(conn, alice)) == pending_before - 1

    adm = AppTest.from_file(APP, default_timeout=30).run()
    adm = _login(adm, "admin@shieldflow.test", "AdminPass12345")
    assert not adm.exception
    run_btn = next(b for b in adm.button if "Run due scans now" in b.label)
    run_btn.click()
    adm = adm.run()
    assert not adm.exception
    labels = {m.label: m.value for m in adm.metric}
    # 1 manual risk + 1 added when the customer clicked Approve on a risk suggestion
    assert labels["Open risks (high+critical)"] == "2 (1)"
    assert labels["Email checks (grade D/F)"] == "1 (0)"
    assert labels["Customers"] == "1" and labels["Monthly recurring revenue (MRR)"] == "CA$0.00"   # trial != revenue
    assert "Projected MRR (selected plans)" not in labels


def test_ai_agents_page_and_security_assistant_chat(conn, settings, alice):
    at = AppTest.from_file(APP, default_timeout=30).run()
    at = _login(at, "alice@example.ca", "AlicePass123")
    nav = at.sidebar.radio[0]
    nav.set_value("🤖 AI Agents")
    at = at.run()
    assert not at.exception
    assert any("Rule-based (no AI key set)" in i.value for i in at.info)
    nav = at.sidebar.radio[0]
    nav.set_value("💬 Security Assistant")
    at = at.run()
    at.chat_input[0].set_value("What is DMARC?").run()
    assert not at.exception
    texts = [t.value for t in at.text]
    assert any("DMARC tells receiving mail servers" in t for t in texts)
    assert any("Rule-based (no AI key set)" in c.value for c in at.caption)


def test_streamlit_secrets_are_read_for_ai_settings(conn, alice):
    """On Streamlit Community Cloud keys live in st.secrets; the app must pick them up (no AI call is made)."""
    import os
    try:
        at = AppTest.from_file(APP, default_timeout=30)
        at.secrets["LLM_PROVIDER"] = "groq"
        at.secrets["LLM_API_KEY"] = "test-key-not-real"
        at = at.run()
        at = _login(at, "alice@example.ca", "AlicePass123")
        nav = at.sidebar.radio[0]
        nav.set_value("🤖 AI Agents")
        at = at.run()
        assert not at.exception
        assert any("AI (groq / openai/gpt-oss-20b)" in s.value for s in at.success)
    finally:
        for k in ("LLM_PROVIDER", "LLM_API_KEY"):
            os.environ.pop(k, None)
