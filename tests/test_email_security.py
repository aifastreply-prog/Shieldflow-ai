"""Email security tests. DNS is always faked (no network)."""
import base64
import io
import json

import pytest

from shieldflow import email_security as es
from shieldflow import vulns, websites
from shieldflow.ratelimit import RateLimitError
from tests.conftest import PUBLIC_IP, fake_resolver

KEY_2048 = base64.b64encode(b"\x30" * 294).decode()
KEY_1024 = base64.b64encode(b"\x30" * 162).decode()


def dns(records: dict):
    """records: {(name, type): [values]}; anything else -> no record."""
    calls = []

    def lookup(name, rtype):
        calls.append((name, rtype))
        return list(records.get((name, rtype), []))
    lookup.calls = calls
    return lookup


STRONG = {
    ("shop.example.ca", "MX"): ["10 mx.shop.example.ca"],
    ("shop.example.ca", "TXT"): ["google-site-verification=abc", "v=spf1 include:_spf.google.com -all"],
    ("_dmarc.shop.example.ca", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@shop.example.ca"],
    ("google._domainkey.shop.example.ca", "TXT"): [f"v=DKIM1; k=rsa; p={KEY_2048}"],
}


def ids(result):
    return {f.check_id: f for f in result["findings"]}


def test_strong_domain_gets_grade_a():
    r = es.evaluate_domain("shop.example.ca", dns(STRONG))
    assert [f for f in r["findings"] if not f.passed] == []
    assert r["grade"] == "A" and r["score"] == 100
    assert r["spf"].startswith("v=spf1") and "google" in r["dkim_found"]


def test_nothing_published():
    r = es.evaluate_domain("shop.example.ca", dns({("shop.example.ca", "MX"): ["10 mx.x.ca"]}))
    f = ids(r)
    assert f["spf"].severity == "high" and not f["spf"].passed
    assert f["dmarc"].severity == "high"
    assert f["dkim"].severity == "medium" and "not proof" in f["dkim"].explanation
    assert r["grade"] == "F"


def test_no_mx_lowers_spf_severity_but_still_flags():
    f = ids(es.evaluate_domain("shop.example.ca", dns({})))
    assert f["mx"].passed and f["spf"].severity == "medium"


@pytest.mark.parametrize("record,sev", [
    ("v=spf1 include:x.com +all", "critical"), ("v=spf1 include:x.com all", "critical"),
    ("v=spf1 include:x.com ?all", "medium"), ("v=spf1 include:x.com ~all", "low"),
    ("v=spf1 include:x.com", "medium"),
])
def test_spf_all_qualifiers(record, sev):
    out, _ = es.check_spf([record], True)
    f = {x.check_id: x for x in out}["spf_all"]
    assert not f.passed and f.severity == sev


def test_spf_strict_and_redirect_ok():
    out, _ = es.check_spf(["v=spf1 ip4:203.0.113.5 -all"], True)
    assert all(f.passed for f in out)
    out, _ = es.check_spf(["v=spf1 redirect=_spf.example.com"], True)
    assert "spf_all" not in {f.check_id for f in out if not f.passed}


def test_multiple_spf_records_and_too_many_lookups_and_ptr():
    out, _ = es.check_spf(["v=spf1 -all", "v=spf1 include:a.com -all"], True)
    assert out[0].check_id == "spf" and out[0].severity == "high"
    many = "v=spf1 " + " ".join(f"include:s{i}.com" for i in range(11)) + " -all"
    f = {x.check_id: x for x in es.check_spf([many], True)[0]}
    assert f["spf_lookups"].severity == "high" and not f["spf_lookups"].passed
    f = {x.check_id: x for x in es.check_spf(["v=spf1 ptr -all"], True)[0]}
    assert not f["spf_ptr"].passed


@pytest.mark.parametrize("record,check,sev", [
    ("v=DMARC1; p=none; rua=mailto:a@b.ca", "dmarc_policy", "medium"),
    ("v=DMARC1; rua=mailto:a@b.ca", "dmarc_policy", "high"),
    ("v=DMARC1; p=bogus", "dmarc_policy", "high"),
    ("v=DMARC1; p=reject; pct=25; rua=mailto:a@b.ca", "dmarc_pct", "low"),
    ("v=DMARC1; p=quarantine", "dmarc_rua", "low"),
    ("v=DMARC1; p=reject; sp=none; rua=mailto:a@b.ca", "dmarc_sp", "low"),
])
def test_dmarc_grading(record, check, sev):
    f = {x.check_id: x for x in es.check_dmarc([record])[0]}
    assert not f[check].passed and f[check].severity == sev


def test_dmarc_multiple_and_good():
    assert es.check_dmarc(["v=DMARC1; p=reject", "v=DMARC1; p=none"])[0][0].severity == "high"
    good = es.check_dmarc(["v=DMARC1; p=quarantine; rua=mailto:a@b.ca"])[0]
    assert all(f.passed for f in good)


def test_dkim_user_selector_revoked_and_weak():
    recs = {("custom1._domainkey.shop.example.ca", "TXT"): [f"v=DKIM1; p={KEY_1024}"],
            ("google._domainkey.shop.example.ca", "TXT"): ["v=DKIM1; p="]}
    lookup = dns(recs)
    f = ids(es.evaluate_domain("shop.example.ca", lookup, ["custom1"]))
    assert f["dkim"].passed and "custom1" in f["dkim"].evidence
    assert not f["dkim_weak"].passed
    assert ("custom1._domainkey.shop.example.ca", "TXT") in lookup.calls
    only_revoked = ids(es.evaluate_domain("shop.example.ca", dns(
        {("google._domainkey.shop.example.ca", "TXT"): ["v=DKIM1; p="]})))
    assert not only_revoked["dkim"].passed and "revoked: google" in only_revoked["dkim"].evidence


@pytest.mark.parametrize("bad", ["../etc", "a b", "x" * 70, "-bad", "sel;rm", "a..b"])
def test_invalid_selectors_rejected(bad):
    with pytest.raises(es.EmailCheckError):
        es.clean_selectors([bad])


def test_too_many_selectors():
    with pytest.raises(es.EmailCheckError):
        es.clean_selectors("a,b,c,d,e,f")
    assert es.clean_selectors("S1, s2") == ["s1", "s2"]


def test_doh_parser(monkeypatch):
    payload = {"Status": 0, "Answer": [
        {"type": 16, "data": '"v=spf1 include:_spf.google.com " "-all"'},
        {"type": 5, "data": "alias.example."}]}

    class Resp(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): pass

    seen = []
    monkeypatch.setattr(es.urllib.request, "urlopen",
                        lambda req, timeout: seen.append(req.full_url) or Resp(json.dumps(payload).encode()))
    assert es.doh_dns_lookup("example.ca", "TXT") == ["v=spf1 include:_spf.google.com -all"]
    assert seen[0].startswith("https://cloudflare-dns.com/dns-query?name=example.ca&type=TXT")
    monkeypatch.setattr(es.urllib.request, "urlopen", lambda req, timeout: Resp(b'{"Status": 3}'))
    assert es.doh_dns_lookup("nope.example.ca", "MX") == []
    monkeypatch.setattr(es.urllib.request, "urlopen", lambda req, timeout: Resp(b'{"Status": 2}'))
    with pytest.raises(es.DnsError):
        es.doh_dns_lookup("x.example.ca", "TXT")


# ---------------- stored checks, access control, vulnerabilities ----------------

RES = fake_resolver({"www.shop.example.ca": [PUBLIC_IP], "shop.example.ca": [PUBLIC_IP]})


def test_only_registered_domains_can_be_checked(conn, alice, bob):
    site = websites.add_website(conn, alice, "https://www.shop.example.ca", attested=True, resolver=RES)
    assert es.allowed_domains(site) == ["www.shop.example.ca", "shop.example.ca"]
    with pytest.raises(es.EmailCheckError, match="only check"):
        es.run_email_check(conn, alice, site["id"], "gmail.com", lookup=dns(STRONG))
    with pytest.raises(websites.WebsiteError):
        es.run_email_check(conn, bob, site["id"], lookup=dns(STRONG))     # not bob's site
    chk = es.run_email_check(conn, alice, site["id"], lookup=dns(STRONG))  # defaults to shop.example.ca
    assert chk["domain"] == "shop.example.ca" and chk["grade"] == "A"
    with pytest.raises(es.EmailCheckError):
        es.get_check(conn, bob, chk["id"])
    assert es.list_checks(conn, bob) == []


def test_check_cooldown_and_dns_failure_recorded(conn, alice):
    site = websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=RES)
    es.run_email_check(conn, alice, site["id"], lookup=dns(STRONG))
    with pytest.raises(RateLimitError):
        es.run_email_check(conn, alice, site["id"], lookup=dns(STRONG), cooldown_seconds=60)

    def broken(name, rtype):
        raise es.DnsError("DNS lookup failed for shop.example.ca (Timeout)")
    chk = es.run_email_check(conn, alice, site["id"], lookup=broken, cooldown_seconds=0)
    assert chk["status"] == "failed" and "Timeout" in chk["error"]


def test_email_issues_become_vulns_and_get_verified(conn, alice):
    site = websites.add_website(conn, alice, "https://shop.example.ca", attested=True, resolver=RES)
    weak = dict(STRONG)
    weak[("_dmarc.shop.example.ca", "TXT")] = ["v=DMARC1; p=none; rua=mailto:d@shop.example.ca"]
    es.run_email_check(conn, alice, site["id"], lookup=dns(weak), cooldown_seconds=0)
    items = vulns.list_vulns(conn, alice)
    assert [(v["source"], v["check_id"], v["status"]) for v in items] == [("email", "dmarc_policy", "open")]
    # a DNS failure must NOT mark anything verified
    es.run_email_check(conn, alice, site["id"], lookup=lambda n, t: (_ for _ in ()).throw(es.DnsError("x")),
                       cooldown_seconds=0)
    assert vulns.list_vulns(conn, alice)[0]["status"] == "open"
    es.run_email_check(conn, alice, site["id"], lookup=dns(STRONG), cooldown_seconds=0)
    v = vulns.list_vulns(conn, alice)[0]
    assert v["status"] == "verified"
    _, history = vulns.get_vuln(conn, alice, v["id"])
    assert "no longer detects" in history[-1]["note"]


def test_grade_scale():
    assert [es.grade(x) for x in (100, 95, 90, 85, 75, 60, 59)] == ["A", "A", "B", "B", "C", "D", "F"]


def test_non_sending_domain_null_mx_and_revoked_wildcard():
    recs = {("parked.example.ca", "MX"): ["0 ."],
            ("parked.example.ca", "TXT"): ["v=spf1 -all"],
            ("_dmarc.parked.example.ca", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@x.ca"]}
    # wildcard revoked DKIM key answers every selector
    lookup_records = dict(recs)
    for sel in es.COMMON_DKIM_SELECTORS:
        lookup_records[(f"{sel}._domainkey.parked.example.ca", "TXT")] = ["v=DKIM1; p="]
    r = es.evaluate_domain("parked.example.ca", dns(lookup_records))
    f = ids(r)
    assert f["mx"].passed and "null MX" in f["mx"].title
    assert f["dkim"].passed and "not needed" in f["dkim"].title
    assert r["dkim_found"] == {} and r["non_sending"] and r["grade"] == "A"


def test_sending_domain_still_needs_dkim():
    r = es.evaluate_domain("shop.example.ca", dns({("shop.example.ca", "MX"): ["10 mx.x.ca"],
                                                   ("shop.example.ca", "TXT"): ["v=spf1 include:x.com -all"]}))
    assert not ids(r)["dkim"].passed
