"""Phase 5 Streamlit pages rendered headlessly with real data and clicked through."""
from datetime import datetime, timedelta, timezone

from streamlit.testing.v1 import AppTest

from shieldflow import analytics, cloud, compliance, incidents, workflow
from shieldflow.agents import reporting as rs
from shieldflow.scanner import CertInfo
from tests.test_phase5 import add_site, scan
from tests.test_streamlit_app import APP, _login


def _goto(at, label):
    at.sidebar.radio[0].set_value(label)
    return at.run()


def _start(email="alice@example.ca", pw="AlicePass123"):
    at = AppTest.from_file(APP, default_timeout=40).run()
    return _login(at, email, pw)


def test_compliance_page_mark_control(conn, alice):
    at = _goto(_start(), "📋 Compliance")
    assert not at.exception, at.exception
    assert any("NOT a SOC 2 report" in w.value for w in at.warning)
    assert any(m.label == "Readiness" and m.value == "0%" for m in at.metric)
    # first control form: set status Implemented + note, save
    status_boxes = [s for s in at.selectbox if s.label == "Status"]
    status_boxes[0].set_value("implemented")
    [t for t in at.text_area if t.label.startswith("Evidence note")][0].input("Code of conduct signed by all staff")
    at = [b for b in at.button if b.label == "Save"][0].click().run()
    assert not at.exception, at.exception
    r = compliance.readiness(conn, alice, "soc2")
    assert r["implemented"] == 1
    assert compliance.checklist(conn, alice, "soc2")["controls"][0]["evidence_note"].startswith("Code of conduct")
    at.radio(key="comp_fw").set_value("iso27001")
    at = at.run()
    assert not at.exception and any("ISO" in c.value for c in at.caption)


def test_cloud_page_questionnaire_and_coming_soon(conn, alice):
    at = _goto(_start(), "☁️ Cloud Security")
    assert not at.exception, at.exception
    assert any("never asks for cloud keys" in i.value for i in at.info)
    assert any("Coming soon" in i.value for i in at.info)
    at.radio(key="cq_mfa_admin").set_value("no")
    at.radio(key="cq_backups_enabled").set_value("yes")
    at = [b for b in at.button if b.label == "Save answers"][0].click().run()
    assert not at.exception, at.exception
    la = cloud.latest_assessment(conn, alice)
    assert la["answers"]["mfa_admin"] == "no" and la["answers"]["backups_enabled"] == "yes"
    assert any(m.label == "Posture score" for m in at.metric)
    # storage check without attestation -> error, never fetched
    at.text_input(key="cloud_url").input("https://my-bucket.s3.amazonaws.com/")
    at = [b for b in at.button if b.label == "🔎 Check storage URL"][0].click().run()
    assert any("confirm you own" in e.value for e in at.error)


def test_incidents_page_create_update(conn, alice):
    at = _goto(_start(), "🚨 Incidents")
    assert not at.exception, at.exception
    [t for t in at.text_input if t.label == "Title"][0].input("Suspicious login")
    [s for s in at.selectbox if s.label == "Severity"][0].set_value("high")
    at = [b for b in at.button if b.label == "Create incident"][0].click().run()
    assert not at.exception, at.exception
    items = incidents.list_incidents(conn, alice)
    assert len(items) == 1 and items[0]["severity"] == "high"
    st_boxes = [s for s in at.selectbox if s.label == "Status"]
    st_boxes[0].set_value("investigating")
    [t for t in at.text_area if t.label == "Add a note to the timeline"][0].input("Reset password")
    at = [b for b in at.button if b.label == "Update"][0].click().run()
    assert not at.exception, at.exception
    inc = incidents.get(conn, alice, items[0]["id"])
    assert inc["status"] == "investigating" and inc["timeline"][-1]["note"] == "Reset password"


def test_incident_suggestion_banner_and_approval_caption(conn, settings, alice):
    site = add_site(conn, alice)
    exp = lambda _t: CertInfo(valid=True, not_after=datetime.now(timezone.utc) - timedelta(days=1), days_left=-1,
                              issuer="CA", tls_version="TLSv1.3")
    scan(conn, settings, alice, site, cert=exp)
    at = _goto(_start(), "🚨 Incidents")
    assert any("incident suggestion" in w.value for w in at.warning)
    at = _goto(at, "✅ Approvals")
    assert not at.exception
    assert any("Approving opens an incident" in c.value for c in at.caption)


def test_reports_page_tabs_pdf_schedule_outbox(conn, settings, alice):
    site = add_site(conn, alice)
    scan(conn, settings, alice, site)
    at = _goto(_start(), "📈 Reports & Analytics")
    assert not at.exception, at.exception
    assert any(m.label == "Average score" for m in at.metric)
    at = [b for b in at.button if b.label == "📄 Prepare PDF report"][0].click().run()
    assert not at.exception, at.exception
    assert any("ready" in s.value for s in at.success)
    assert len(analytics.list_generated(conn, alice)) == 1
    at = [b for b in at.button if b.label == "Create schedule"][0].click().run()
    assert not at.exception, at.exception
    sch = rs.list_schedules(conn, alice)
    assert len(sch) == 1 and sch[0]["recipient_email"] == "alice@example.ca"
    at = [b for b in at.button if b.label == "▶️ Run now"][0].click().run()
    assert not at.exception, at.exception
    assert any("waiting on the Approvals page" in s.value for s in at.success)
    appr = next(a for a in workflow.list_approvals(conn, alice, "pending") if a["action_type"] == "deliver_report")
    workflow.decide_approval(conn, alice, appr["id"], "approved")
    at = at.run()
    assert any("SIMULATED" in t.value for t in at.text)
    assert any("NOT sent" in i.value for i in at.info)


def test_admin_reports_and_module_selector(conn, settings, admin, alice):
    scan(conn, settings, alice, add_site(conn, alice))
    at = _goto(_start("admin@shieldflow.test", "AdminPass12345"), "📈 Reports & Analytics")
    assert not at.exception, at.exception
    sel = at.selectbox(key="rep_owner")
    sel.set_value(alice["id"])
    at = at.run()
    assert not at.exception
    for name in ("Compliance Automation (SOC 2 / ISO 27001)", "Cloud Security Monitoring", "Incident Management",
                 "Security Reports & Analytics"):
        s = at.sidebar.selectbox[0]
        s.set_value(name)
        at = at.run()
        assert not at.exception, (name, at.exception)
        assert not any("Coming soon (planned" in i.value for i in at.info), name
