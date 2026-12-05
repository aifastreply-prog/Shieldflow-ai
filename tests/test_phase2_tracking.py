"""Vulnerability Management, Risk Management, scheduler and website deletion."""
from datetime import date, datetime, timedelta, timezone

import pytest

from shieldflow import audit, risk, scheduler, vulns, websites, workflow
from shieldflow.ratelimit import RateLimitError
from shieldflow.scanner import SafeFetcher
from tests.conftest import GOOD_HEADERS, PUBLIC_IP, FakeTransport, fake_resolver, good_cert, resp

RES = fake_resolver({"shop.example.ca": [PUBLIC_IP]})


def fetcher(https_headers, http_status=200, https_status=200):
    routes = {"https://shop.example.ca/": resp(https_status, https_headers)}
    routes["http://shop.example.ca/"] = (resp(301, [("Location", "https://shop.example.ca/")])
                                         if http_status == 301 else resp(200, []))
    return SafeFetcher(resolver=RES, transport=FakeTransport(routes))


WEAK = [("Server", "Apache/2.4.1"), ("Set-Cookie", "sid=1")]


def scan(conn, settings, user, site_id, f):
    return workflow.run_scan(conn, user, site_id, settings, fetcher=f, cert_getter=good_cert)


@pytest.fixture
def site(conn, alice):
    return websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=RES)


def test_scan_creates_tracked_vulns_with_due_dates(conn, settings, alice, bob, site):
    scan(conn, settings, alice, site["id"], fetcher(WEAK))
    items = vulns.list_vulns(conn, alice)
    by_check = {v["check_id"]: v for v in items}
    assert {"csp", "hsts", "http_redirect", "cookie:sid", "version_disclosure"} <= set(by_check)
    today = datetime.now(timezone.utc).date()
    assert by_check["csp"]["due_date"] == (today + timedelta(days=30)).isoformat()      # medium
    assert by_check["version_disclosure"]["due_date"] == (today + timedelta(days=90)).isoformat()  # low
    assert all(v["status"] == "open" for v in items)
    assert vulns.list_vulns(conn, bob) == []
    with pytest.raises(vulns.VulnError):
        vulns.get_vuln(conn, bob, items[0]["id"])
    with pytest.raises(vulns.VulnError):
        vulns.update_vuln(conn, bob, items[0]["id"], status="fixed")


def test_manual_updates_and_history(conn, settings, alice, site):
    scan(conn, settings, alice, site["id"], fetcher(WEAK))
    v = vulns.list_vulns(conn, alice)[0]
    with pytest.raises(vulns.VulnError, match="automatically"):
        vulns.update_vuln(conn, alice, v["id"], status="verified")
    with pytest.raises(vulns.VulnError):
        vulns.update_vuln(conn, alice, v["id"], due_date="next week")
    vulns.update_vuln(conn, alice, v["id"], status="in_progress", owner="Sam (web dev)", due_date="2027-01-15",
                      note="Sam is on it")
    upd, hist = vulns.get_vuln(conn, alice, v["id"])
    assert upd["status"] == "in_progress" and upd["owner"] == "Sam (web dev)" and upd["due_date"] == "2027-01-15"
    assert hist[-1]["actor"] == "alice@example.ca" and "Sam is on it" in hist[-1]["note"]


def test_rescan_verifies_fixes_reopens_regressions(conn, settings, alice, site):
    scan(conn, settings, alice, site["id"], fetcher(WEAK))
    csp = next(v for v in vulns.list_vulns(conn, alice) if v["check_id"] == "csp")
    vulns.update_vuln(conn, alice, csp["id"], status="fixed")
    # site fixed everything
    scan(conn, settings, alice, site["id"], fetcher(GOOD_HEADERS, http_status=301))
    assert {v["status"] for v in vulns.list_vulns(conn, alice)} == {"verified"}
    # regression: CSP disappears again
    scan(conn, settings, alice, site["id"], fetcher([h for h in GOOD_HEADERS if h[0] != "Content-Security-Policy"],
                                                    http_status=301))
    csp = vulns.get_vuln(conn, alice, csp["id"])[0]
    assert csp["status"] == "open"


def test_site_down_does_not_verify(conn, settings, alice, site):
    scan(conn, settings, alice, site["id"], fetcher(WEAK))
    down = SafeFetcher(resolver=RES, transport=FakeTransport({}))
    scan(conn, settings, alice, site["id"], down)
    statuses = {v["check_id"]: v["status"] for v in vulns.list_vulns(conn, alice)}
    assert statuses["csp"] == "open"


def test_http_only_response_does_not_falsely_verify_hsts(conn, settings, alice, site):
    scan(conn, settings, alice, site["id"], fetcher(WEAK))
    http_only = SafeFetcher(resolver=RES, transport=FakeTransport({"http://shop.example.ca/": resp(200, [])}))
    scan(conn, settings, alice, site["id"], http_only)
    statuses = {v["check_id"]: v["status"] for v in vulns.list_vulns(conn, alice)}
    assert statuses["hsts"] == "open"


def test_accepted_risk_stays_accepted(conn, settings, alice, site):
    scan(conn, settings, alice, site["id"], fetcher(WEAK))
    v = next(v for v in vulns.list_vulns(conn, alice) if v["check_id"] == "csp")
    vulns.update_vuln(conn, alice, v["id"], status="accepted_risk")
    scan(conn, settings, alice, site["id"], fetcher(WEAK))
    assert vulns.get_vuln(conn, alice, v["id"])[0]["status"] == "accepted_risk"


def test_approving_fix_plan_moves_vuln_in_progress(conn, settings, alice, site):
    scan(conn, settings, alice, site["id"], fetcher(WEAK))
    plan = next(a for a in workflow.list_approvals(conn, alice) if a["action_type"] == "remediation_plan")
    workflow.decide_approval(conn, alice, plan["id"], "approved")
    check = conn.execute("SELECT check_id FROM findings WHERE id=?", (plan["finding_id"],)).fetchone()[0]
    v = next(v for v in vulns.list_vulns(conn, alice) if v["check_id"] == check)
    assert v["status"] == "in_progress"


# ---------------- risks ----------------

def test_risk_scoring_levels_and_validation(conn, alice, bob):
    r = risk.create_risk(conn, alice, "Laptop theft", likelihood=2, impact=4)
    assert r["score"] == 8 and r["level"] == "Medium"
    assert risk.level(4) == "Low" and risk.level(10) == "High" and risk.level(20) == "Critical"
    for bad in (0, 6, "x"):
        with pytest.raises(risk.RiskError):
            risk.create_risk(conn, alice, "Bad", likelihood=bad, impact=3)
    with pytest.raises(risk.RiskError):
        risk.create_risk(conn, alice, "", likelihood=1, impact=1)
    with pytest.raises(risk.RiskError):
        risk.get_risk(conn, bob, r["id"])
    with pytest.raises(risk.RiskError):
        risk.update_risk(conn, bob, r["id"], status="closed")
    upd = risk.update_risk(conn, alice, r["id"], likelihood=5, impact=5, status="mitigating")
    assert upd["score"] == 25 and upd["level"] == "Critical"
    grid = risk.heat_map(conn, alice)
    assert grid[4][4] == 1 and sum(map(sum, grid)) == 1
    assert risk.heat_map(conn, bob) == [[0] * 5 for _ in range(5)]
    risk.update_risk(conn, alice, r["id"], status="closed")
    assert sum(map(sum, risk.heat_map(conn, alice))) == 0


def test_risk_suggestions_need_approval_and_are_not_duplicated(conn, settings, alice, site):
    scan(conn, settings, alice, site["id"], fetcher(WEAK))
    assert risk.list_risks(conn, alice) == []                      # nothing added automatically
    sugg = [a for a in workflow.list_approvals(conn, alice) if a["action_type"] == "add_risk"]
    assert sugg, "expected at least one suggestion"
    scan(conn, settings, alice, site["id"], fetcher(WEAK))          # same issues again
    again = [a for a in workflow.list_approvals(conn, alice) if a["action_type"] == "add_risk"]
    assert len(again) == len(sugg)                                  # no duplicates
    workflow.decide_approval(conn, alice, sugg[0]["id"], "approved")
    risks = risk.list_risks(conn, alice)
    assert len(risks) == 1 and risks[0]["source"] == "suggested"
    if len(sugg) > 1:
        workflow.decide_approval(conn, alice, sugg[1]["id"], "rejected")
        assert len(risk.list_risks(conn, alice)) == 1


def test_admin_approving_customer_suggestion_keeps_customer_owner(conn, settings, alice, admin, site):
    scan(conn, settings, alice, site["id"], fetcher(WEAK))
    sugg = next(a for a in workflow.list_approvals(conn, admin) if a["action_type"] == "add_risk")
    workflow.decide_approval(conn, admin, sugg["id"], "approved")
    assert len(risk.list_risks(conn, alice)) == 1


# ---------------- scheduler ----------------

def test_schedule_and_run_due_scans(conn, settings, alice, site):
    with pytest.raises(websites.WebsiteError):
        websites.set_schedule(conn, alice, site["id"], "hourly")
    from shieldflow import billing, plans
    with pytest.raises(plans.PlanLimitError):          # Phase 4: daily re-scans need Professional or higher
        websites.set_schedule(conn, alice, site["id"], "daily")
    billing.change_plan(conn, alice, "professional")
    websites.set_schedule(conn, alice, site["id"], "daily")
    calls = []

    def fake_scan(c, u, wid):
        calls.append((u["id"], wid))
        return {"id": 99, "status": "completed"}
    now = datetime.now(timezone.utc) + timedelta(seconds=5)
    out = scheduler.run_due_scans(conn, settings, now=now, scan_fn=fake_scan)
    assert calls == [(alice["id"], site["id"])] and out[0]["scan"] == "#99 completed"
    nxt = conn.execute("SELECT next_scan_at FROM websites WHERE id=?", (site["id"],)).fetchone()[0]
    assert datetime.fromisoformat(nxt) - now.replace(microsecond=0) == timedelta(days=1)
    assert scheduler.run_due_scans(conn, settings, now=now, scan_fn=fake_scan) == []   # not due again yet
    websites.set_schedule(conn, alice, site["id"], "off")
    assert scheduler.run_due_scans(conn, settings, now=now + timedelta(days=9), scan_fn=fake_scan) == []


def test_scheduler_respects_rate_limit_and_rechecks_email(conn, settings, alice, site):
    websites.set_schedule(conn, alice, site["id"], "weekly")
    conn.execute("UPDATE websites SET email_domain='shop.example.ca' WHERE id=?", (site["id"],))
    conn.commit()

    def limited(c, u, wid):
        raise RateLimitError("limit")
    now = datetime.now(timezone.utc) + timedelta(seconds=5)
    out = scheduler.run_due_scans(conn, settings, now=now, scan_fn=limited)
    assert out[0]["scan"].startswith("postponed")
    nxt = datetime.fromisoformat(out[0]["next_scan_at"])
    assert nxt - now.replace(microsecond=0) == timedelta(minutes=30)
    emails = []
    out = scheduler.run_due_scans(conn, settings, now=nxt, scan_fn=lambda c, u, w: {"id": 1, "status": "completed"},
                                  email_fn=lambda c, u, w: emails.append(w) or {"id": 7, "status": "completed"})
    assert emails == [site["id"]] and out[0]["email"] == "#7 completed"


def test_scheduler_real_scan_uses_rate_limits(conn, settings, alice, site, monkeypatch):
    monkeypatch.setenv("SITE_COOLDOWN_SECONDS", "600")
    from shieldflow.config import get_settings
    s = get_settings()
    from shieldflow import billing
    billing.change_plan(conn, alice, "professional")    # daily re-scans need Professional (Phase 4)
    scan(conn, s, alice, site["id"], fetcher(WEAK))       # manual scan just now
    websites.set_schedule(conn, alice, site["id"], "daily")
    out = scheduler.run_due_scans(conn, s, now=datetime.now(timezone.utc) + timedelta(seconds=5))
    assert out[0]["scan"].startswith("postponed") and "recently" in out[0]["scan"]


# ---------------- delete website ----------------

def test_delete_website(conn, settings, alice, bob, admin, site):
    scan(conn, settings, alice, site["id"], fetcher(WEAK))
    sugg = next(a for a in workflow.list_approvals(conn, alice) if a["action_type"] == "add_risk")
    workflow.decide_approval(conn, alice, sugg["id"], "approved")
    with pytest.raises(websites.WebsiteError):
        websites.delete_website(conn, bob, site["id"], "shop.example.ca")       # not bob's
    with pytest.raises(websites.WebsiteError, match="type the website name"):
        websites.delete_website(conn, alice, site["id"], "wrong.example.ca")
    websites.delete_website(conn, alice, site["id"], "SHOP.example.ca")
    for table in ("websites", "scans", "findings", "vulnerabilities", "reports", "approvals"):
        assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0, table
    kept = risk.list_risks(conn, alice)
    assert len(kept) == 1 and kept[0]["website_id"] is None
    assert any(e["action"] == "website.delete" for e in audit.list_entries(conn, admin))
    # the same site can be added again afterwards
    websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=RES)


def test_database_migration_adds_phase2_columns(tmp_path):
    """A Phase 1 database (without the new columns) is upgraded automatically."""
    import sqlite3
    from shieldflow.db import connect, init_db
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.executescript("CREATE TABLE websites (id INTEGER PRIMARY KEY, user_id INTEGER, url TEXT, hostname TEXT, "
                      "attested INTEGER, attestation_text TEXT, attested_at TEXT, verification_token TEXT, "
                      "verified INTEGER DEFAULT 0, verified_method TEXT, verified_at TEXT, last_scan_at TEXT, "
                      "created_at TEXT);")
    old.close()
    c = connect(str(path))
    init_db(c)
    cols = {r[1] for r in c.execute("PRAGMA table_info(websites)")}
    assert {"schedule", "next_scan_at", "email_domain", "dkim_selectors"} <= cols
    c.close()
