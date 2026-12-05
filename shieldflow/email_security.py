"""Email Security module: SPF, DKIM and DMARC checks using public DNS records.

These checks only READ public DNS records (the same records every mail server on
the internet reads). Nothing is sent to the domain's mail server and no email is sent.

Only domains that belong to a website the customer registered (and attested) can be
checked: the website's host name, or the same name without a leading "www.".
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import sqlite3
import urllib.parse
import urllib.request
from typing import Callable

from . import audit
from .analysis import Finding, _bad, _ok, risk_score
from .db import rows, utcnow
from .ratelimit import RateLimitError
from .url_safety import LABEL_RE

COMMON_DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "mail",
    "dkim", "smtp", "mandrill", "zoho", "mxvault", "everlytickey1", "fm1", "protonmail",
]
SELECTOR_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$")
MAX_USER_SELECTORS = 5


class EmailCheckError(Exception):
    pass


class DnsError(Exception):
    """DNS server failed or timed out (different from 'no record')."""


# A lookup returns a list of strings: TXT strings joined, or "preference host" for MX.
DnsLookup = Callable[[str, str], list[str]]


def system_dns_lookup(name: str, rtype: str) -> list[str]:
    """Look up records with the computer's normal DNS resolver (dnspython)."""
    import dns.exception
    import dns.resolver

    try:
        answers = dns.resolver.resolve(name, rtype, lifetime=6)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
        raise DnsError(f"DNS lookup failed for {name} ({type(exc).__name__})")
    out = []
    for r in answers:
        if rtype == "TXT":
            out.append(b"".join(r.strings).decode("utf-8", "replace"))
        elif rtype == "MX":
            out.append(f"{r.preference} {str(r.exchange).rstrip('.')}")
        else:
            out.append(r.to_text())
    return out


def doh_dns_lookup(name: str, rtype: str) -> list[str]:
    """Look up records through Cloudflare's public DNS-over-HTTPS service.
    Useful on hosts whose own DNS is filtered. Set EMAIL_DNS_MODE=doh to use it."""
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(url, headers={"accept": "application/dns-json",
                                               "User-Agent": "ShieldFlowAI-EmailCheck/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read(200_000))
    except Exception as exc:
        raise DnsError(f"DNS-over-HTTPS lookup failed for {name}: {type(exc).__name__}")
    if data.get("Status") == 3:  # NXDOMAIN
        return []
    if data.get("Status") not in (0, None):
        raise DnsError(f"DNS lookup failed for {name} (status {data.get('Status')})")
    want = {"TXT": 16, "MX": 15}.get(rtype)
    out = []
    for a in data.get("Answer", []):
        if want and a.get("type") != want:
            continue
        value = a.get("data", "")
        if rtype == "TXT":
            # TXT data comes back as one or more quoted strings: "part1" "part2"
            parts = re.findall(r'"((?:[^"\\]|\\.)*)"', value)
            value = "".join(parts) if parts else value
        elif rtype == "MX":
            value = value.rstrip(".")
        out.append(value)
    return out


def default_lookup() -> DnsLookup:
    return doh_dns_lookup if os.environ.get("EMAIL_DNS_MODE", "system").lower() == "doh" else system_dns_lookup


# ---------------- parsing & grading ----------------

def _tags(record: str) -> dict:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def _mx_host(record: str) -> str:
    parts = record.split()
    return parts[1].rstrip(".") if len(parts) > 1 else ""


def is_null_mx(mx: list[str]) -> bool:
    """RFC 7505 'null MX' (0 .) = the domain says it never accepts email."""
    return bool(mx) and all(_mx_host(m) == "" for m in mx)


def check_mx(mx: list[str]) -> list[Finding]:
    if is_null_mx(mx):
        return [_ok("mx", "Domain declares it accepts no email (null MX)",
                    "This domain publishes a 'null MX' record, meaning it does not receive email.", "0 .")]
    if mx:
        hosts = ", ".join(sorted(_mx_host(m) for m in mx))[:200]
        return [_ok("mx", "Mail servers (MX) found", "This domain receives email.", hosts)]
    return [_ok("mx", "No mail servers (MX)",
                "This domain does not appear to receive email. It still needs SPF and DMARC so "
                "nobody can send fake email in its name.")]


def check_spf(txt: list[str], has_mx: bool) -> tuple[list[Finding], str | None]:
    records = [t.strip() for t in txt if t.strip().lower().startswith("v=spf1")]
    if not records:
        return [_bad("spf", "No SPF record", "high" if has_mx else "medium",
                     "SPF lists the servers allowed to send email for your domain. Without it, "
                     "criminals can more easily send fake emails that look like they come from you.",
                     "Add a TXT record on your domain, e.g. v=spf1 include:<your email provider> -all "
                     "(or v=spf1 -all if the domain never sends email).")], None
    if len(records) > 1:
        return [_bad("spf", "More than one SPF record", "high",
                     "Having two or more SPF records is an error: receiving servers treat SPF as broken.",
                     "Merge them into a single v=spf1 record.", " | ".join(records)[:300])], records[0]
    rec = records[0]
    terms = rec.split()[1:]
    out = [_ok("spf", "SPF record found", "Your domain lists its allowed email senders.", rec[:300])]
    all_term = next((t for t in terms if re.fullmatch(r"[+\-~?]?all", t.lower())), None)
    redirect = any(t.lower().startswith("redirect=") for t in terms)
    if all_term is None and not redirect:
        out.append(_bad("spf_all", "SPF has no ending rule", "medium",
                        "The SPF record does not say what to do with servers that are not listed.",
                        "End the record with -all (reject) or ~all (soft-fail).", rec[:300]))
    elif all_term in ("+all", "all"):
        out.append(_bad("spf_all", "SPF allows every server (+all)", "critical",
                        "'+all' tells the world that ANY server may send email as you - SPF gives no protection.",
                        "Replace +all with -all (or ~all while testing).", rec[:300]))
    elif all_term == "?all":
        out.append(_bad("spf_all", "SPF is neutral (?all)", "medium",
                        "'?all' means 'no opinion', so fake email is not stopped.",
                        "Use ~all, then -all once you have confirmed all your senders are listed.", rec[:300]))
    elif all_term == "~all":
        out.append(_bad("spf_all", "SPF soft-fail (~all)", "low",
                        "'~all' marks unlisted senders as suspicious but does not reject them.",
                        "When you are sure every sender is listed, switch to -all. With a DMARC "
                        "reject/quarantine policy ~all is acceptable.", rec[:300]))
    elif all_term:
        out.append(_ok("spf_all", "SPF rejects unlisted servers (-all)", "Strict SPF policy.", all_term))
    lookups = sum(1 for t in terms if re.match(r"^[+\-~?]?(include:|a\b|a:|a/|mx\b|mx:|mx/|ptr|exists:|redirect=)",
                                                t.lower()))
    if lookups > 10:
        out.append(_bad("spf_lookups", "SPF needs too many DNS lookups", "high",
                        f"The record needs {lookups} DNS lookups at the top level; the limit is 10, so SPF fails.",
                        "Remove unused include: entries or flatten the record.", rec[:300]))
    else:
        out.append(_ok("spf_lookups", "SPF lookup count OK",
                       f"{lookups} top-level DNS lookups (limit 10; nested includes not counted).", str(lookups)))
    if any(t.lower().lstrip("+-~?").startswith("ptr") for t in terms):
        out.append(_bad("spf_ptr", "SPF uses the deprecated 'ptr' mechanism", "low",
                        "'ptr' is slow and unreliable; many receivers ignore it.",
                        "Replace ptr with ip4:/ip6:/include: entries.", rec[:300]))
    return out, rec


def check_dmarc(txt: list[str]) -> tuple[list[Finding], str | None]:
    records = [t.strip() for t in txt if t.strip().lower().replace(" ", "").startswith("v=dmarc1")]
    if not records:
        return [_bad("dmarc", "No DMARC record", "high",
                     "DMARC tells receiving mail servers what to do with email that fails SPF/DKIM "
                     "checks and sends you reports. Without it, spoofed email is usually delivered.",
                     "Add a TXT record at _dmarc.<your domain>: v=DMARC1; p=none; rua=mailto:you@yourdomain "
                     "- then move to p=quarantine and p=reject after reviewing reports.")], None
    if len(records) > 1:
        return [_bad("dmarc", "More than one DMARC record", "high",
                     "Multiple DMARC records make DMARC invalid.", "Keep exactly one record at _dmarc.",
                     " | ".join(records)[:300])], records[0]
    rec = records[0]
    tags = _tags(rec)
    out = [_ok("dmarc", "DMARC record found", "Your domain publishes a DMARC policy.", rec[:300])]
    policy = tags.get("p", "").lower()
    if policy not in ("none", "quarantine", "reject"):
        out.append(_bad("dmarc_policy", "DMARC policy missing or invalid", "high",
                        "The record has no valid p= policy, so it is ignored.",
                        "Set p=none, p=quarantine or p=reject.", rec[:300]))
    elif policy == "none":
        out.append(_bad("dmarc_policy", "DMARC is in monitoring mode only (p=none)", "medium",
                        "p=none collects reports but does not stop fake email.",
                        "After checking reports, change to p=quarantine, then p=reject.", rec[:300]))
    else:
        out.append(_ok("dmarc_policy", f"DMARC enforced (p={policy})",
                       "Email that fails checks is quarantined or rejected.", f"p={policy}"))
    try:
        pct = int(tags.get("pct", "100"))
    except ValueError:
        pct = 100
    if policy in ("quarantine", "reject") and pct < 100:
        out.append(_bad("dmarc_pct", f"DMARC applies to only {pct}% of email", "low",
                        "The policy is only applied to part of the failing email.",
                        "Raise pct to 100 (or remove pct).", rec[:300]))
    else:
        out.append(_ok("dmarc_pct", "DMARC applies to all email", "pct is 100%.", f"pct={pct}"))
    if not tags.get("rua"):
        out.append(_bad("dmarc_rua", "No DMARC reports requested", "low",
                        "Without rua=, you never learn who is sending email as your domain.",
                        "Add rua=mailto:dmarc@yourdomain (or a free DMARC report service address).", rec[:300]))
    else:
        out.append(_ok("dmarc_rua", "DMARC reports requested", "You receive aggregate reports.", tags["rua"][:200]))
    sp = tags.get("sp", "").lower()
    if sp == "none" and policy in ("quarantine", "reject"):
        out.append(_bad("dmarc_sp", "Subdomains are not protected (sp=none)", "low",
                        "Your main domain is protected but sub-domains (like billing.yourdomain) are not.",
                        "Remove sp=none or set sp=quarantine/reject.", rec[:300]))
    else:
        out.append(_ok("dmarc_sp", "Subdomain policy OK", "Subdomains follow the main policy or stricter.",
                       f"sp={sp or '(same as p)'}"))
    return out, rec


def _key_bits(p_value: str) -> int | None:
    try:
        der = base64.b64decode(re.sub(r"\s+", "", p_value), validate=False)
    except (binascii.Error, ValueError):
        return None
    if not der:
        return None
    # RSA public keys: ~162 bytes for 1024-bit, ~294 bytes for 2048-bit.
    return 1024 if len(der) < 200 else 2048 if len(der) < 400 else 4096


def check_dkim(found: dict[str, str], checked: list[str], non_sending: bool = False) -> list[Finding]:
    valid = {}
    revoked = []
    for sel, rec in found.items():
        tags = _tags(rec)
        if "p" not in tags:
            continue
        if not tags["p"]:
            revoked.append(sel)
        else:
            valid[sel] = tags
    out = []
    if not valid and non_sending:
        return [_ok("dkim", "DKIM not needed (domain sends no email)",
                    "The SPF record (v=spf1 -all) or null MX says this domain never sends email, so no DKIM "
                    "key is expected." + (" Revoked (empty) keys are published, which is good practice." if revoked else ""),
                    f"revoked: {', '.join(revoked)}" if revoked else "")]
    if not valid:
        out.append(_bad("dkim", "No DKIM key found at the selectors checked", "medium",
                        f"DKIM adds a digital signature to your email. We looked at {len(checked)} common "
                        "selector names and found no key. Your provider may use a different selector name, so "
                        "this is not proof DKIM is missing.",
                        "Turn on DKIM in your email provider (Google Workspace, Microsoft 365, etc.). If it is "
                        "already on, find the selector in an email header (DKIM-Signature: ... s=SELECTOR) "
                        "and add it in ShieldFlow.", ", ".join(checked)[:300] + (
                            f"; revoked: {', '.join(revoked)}" if revoked else "")))
        return out
    weak = [s for s, t in valid.items() if t.get("k", "rsa").lower() == "rsa" and (_key_bits(t["p"]) or 2048) <= 1024]
    out.append(_ok("dkim", "DKIM key found", "Email from your domain can be signed and verified.",
                   "selectors: " + ", ".join(sorted(valid))))
    if weak:
        out.append(_bad("dkim_weak", "Weak 1024-bit DKIM key", "low",
                        "1024-bit RSA keys are considered weak today.",
                        "Rotate to a 2048-bit DKIM key in your email provider.", ", ".join(weak)))
    else:
        out.append(_ok("dkim_weak", "DKIM key strength OK", "No 1024-bit keys found.", ", ".join(sorted(valid))))
    return out


def evaluate_domain(domain: str, lookup: DnsLookup, selectors: list[str] | None = None) -> dict:
    """Run all checks for one domain. Returns findings + raw records. Raises DnsError."""
    mx = lookup(domain, "MX")
    findings = check_mx(mx)
    spf_findings, spf = check_spf(lookup(domain, "TXT"), bool(mx))
    dmarc_findings, dmarc = check_dmarc(lookup(f"_dmarc.{domain}", "TXT"))
    checked = list(dict.fromkeys((selectors or []) + COMMON_DKIM_SELECTORS))
    found = {}
    for sel in checked:
        recs = [r for r in lookup(f"{sel}._domainkey.{domain}", "TXT") if "p=" in r.replace(" ", "")]
        if recs:
            found[sel] = recs[0]
    non_sending = is_null_mx(mx) or bool(spf and spf.lower().split() == ["v=spf1", "-all"])
    findings += spf_findings + dmarc_findings + check_dkim(found, checked, non_sending)
    score, _level = risk_score(findings)
    valid_keys = {k: v for k, v in found.items() if _tags(v).get("p")}
    return {"findings": findings, "spf": spf, "dmarc": dmarc, "mx": mx, "dkim_found": valid_keys,
            "non_sending": non_sending,
            "score": score, "grade": grade(score)}


def grade(score: int) -> str:
    """A 95+, B 85+, C 70+, D 60+, F below 60 (e.g. no SPF and no DMARC = F)."""
    return "A" if score >= 95 else "B" if score >= 85 else "C" if score >= 70 else "D" if score >= 60 else "F"


# ---------------- database / access control ----------------

def allowed_domains(site: dict) -> list[str]:
    host = site["hostname"]
    out = [host]
    if host.startswith("www.") and host.count(".") >= 2:
        out.append(host[4:])
    return out


def clean_selectors(raw: list[str] | str | None) -> list[str]:
    if not raw:
        return []
    items = raw.replace(",", " ").split() if isinstance(raw, str) else raw
    out = []
    for s in items:
        s = s.strip().lower()
        if not s:
            continue
        if not SELECTOR_RE.match(s) or not all(LABEL_RE.match(p) for p in s.split(".")):
            raise EmailCheckError(f"Invalid DKIM selector: {s[:40]}")
        out.append(s)
    if len(out) > MAX_USER_SELECTORS:
        raise EmailCheckError(f"Please enter at most {MAX_USER_SELECTORS} selectors.")
    return out


def run_email_check(conn: sqlite3.Connection, user: dict, website_id: int, domain: str | None = None,
                    selectors: list[str] | str | None = None, *, lookup: DnsLookup | None = None,
                    cooldown_seconds: int = 60, ip: str | None = None, actor: str | None = None) -> dict:
    from datetime import datetime, timezone

    from .websites import get_website   # local import avoids a cycle
    from . import vulns, risk

    site = get_website(conn, user, website_id)
    if not site["attested"]:
        raise EmailCheckError("Ownership/permission must be confirmed first.")
    from .plans import check as plan_check
    plan_check(conn, user, "email_check", owner_id=site["user_id"])
    options = allowed_domains(site)
    domain = (domain or site.get("email_domain") or options[-1]).strip().lower().rstrip(".")
    if domain not in options:
        raise EmailCheckError("You can only check the email domain of a website you registered: "
                              + " or ".join(options))
    sel = clean_selectors(selectors if selectors is not None else site.get("dkim_selectors"))
    last = conn.execute("SELECT checked_at FROM email_checks WHERE website_id=? ORDER BY id DESC LIMIT 1",
                        (website_id,)).fetchone()
    if last and cooldown_seconds:
        elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(last["checked_at"])).total_seconds()
        if elapsed < cooldown_seconds:
            raise RateLimitError(f"Email security was checked recently. Try again in {int(cooldown_seconds - elapsed) + 1} s.")
    conn.execute("UPDATE websites SET email_domain=?, dkim_selectors=? WHERE id=?",
                 (domain, " ".join(sel) or None, website_id))
    owner_id = site["user_id"]
    lookup = lookup or default_lookup()
    try:
        result = evaluate_domain(domain, lookup, sel)
    except DnsError as exc:
        cur = conn.execute("INSERT INTO email_checks(website_id, user_id, requested_by, domain, status, checked_at, error)"
                           " VALUES (?,?,?,?, 'failed', ?, ?)",
                           (website_id, owner_id, user["id"], domain, utcnow(), str(exc)[:300]))
        conn.commit()
        audit.log(conn, "email.check_failed", user=user, target=f"website:{website_id}",
                  details={"domain": domain, "error": str(exc)[:200], "actor": actor}, ip=ip)
        return dict(conn.execute("SELECT * FROM email_checks WHERE id=?", (cur.lastrowid,)).fetchone())
    now = utcnow()
    cur = conn.execute(
        "INSERT INTO email_checks(website_id, user_id, requested_by, domain, status, checked_at, score, grade, "
        "spf_record, dmarc_record, dkim_selectors, mx_hosts) VALUES (?,?,?,?, 'completed', ?,?,?,?,?,?,?)",
        (website_id, owner_id, user["id"], domain, now, result["score"], result["grade"], result["spf"],
         result["dmarc"], ", ".join(sorted(result["dkim_found"])) or None, ", ".join(result["mx"])[:500] or None))
    check_id = cur.lastrowid
    for f in result["findings"]:
        conn.execute(
            "INSERT INTO email_findings(email_check_id, website_id, user_id, check_id, title, severity, passed, "
            "explanation, recommendation, evidence, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (check_id, website_id, owner_id, f.check_id, f.title, f.severity, int(f.passed), f.explanation,
             f.recommendation, f.evidence, now))
    conn.commit()
    vulns.sync(conn, owner_id, website_id, "email", [f.to_dict() for f in result["findings"]],
               evaluated=True, rescan_label=f"email check #{check_id}")
    risk.suggest_from_vulns(conn, owner_id, website_id)
    audit.log(conn, "email.check", user=user, target=f"website:{website_id}",
              details={"domain": domain, "grade": result["grade"], "score": result["score"], "actor": actor}, ip=ip)
    return dict(conn.execute("SELECT * FROM email_checks WHERE id=?", (check_id,)).fetchone())


def list_checks(conn, user, website_id: int | None = None) -> list[dict]:
    sql = "SELECT e.*, w.hostname FROM email_checks e JOIN websites w ON w.id=e.website_id WHERE 1=1"
    params: tuple = ()
    if user["role"] != "admin":
        sql += " AND e.user_id=?"
        params += (user["id"],)
    if website_id is not None:
        sql += " AND e.website_id=?"
        params += (website_id,)
    return rows(conn.execute(sql + " ORDER BY e.id DESC LIMIT 100", params))


def get_check(conn, user, check_id: int) -> tuple[dict, list[dict]]:
    row = conn.execute("SELECT * FROM email_checks WHERE id=?", (check_id,)).fetchone()
    if not row or (user["role"] != "admin" and row["user_id"] != user["id"]):
        raise EmailCheckError("Email check not found.")
    findings = rows(conn.execute(
        "SELECT * FROM email_findings WHERE email_check_id=? ORDER BY passed, CASE severity WHEN 'critical' THEN 0 "
        "WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id", (check_id,)))
    return dict(row), findings
