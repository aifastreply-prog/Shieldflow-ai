"""Customer websites: registration, ownership attestation and verification.

A website can only be scanned after the customer ticks the box confirming they
own it or have WRITTEN permission to assess it. That confirmation is stored
with a timestamp. Optional extra proof (domain verification):
  1. DNS TXT record   _shieldflow-verify.<domain>  ->  shieldflow-verify=<token>
  2. or a file at     https://<domain>/.well-known/shieldflow-verify.txt
     containing       shieldflow-verify=<token>
"""
from __future__ import annotations

import secrets
import sqlite3

from . import audit
from .db import rows, utcnow
from .scanner import SafeFetcher
from .url_safety import UnsafeURLError, validate_url

ATTESTATION_TEXT = (
    "I confirm that I own this website, or I have written permission from its owner, "
    "to run passive security checks on it with ShieldFlow AI."
)
WELL_KNOWN_PATH = "/.well-known/shieldflow-verify.txt"


class WebsiteError(Exception):
    pass


def _check_owner(website: dict | None, user: dict) -> dict:
    """Customers may only touch their own websites. Admins may see all."""
    if not website:
        raise WebsiteError("Website not found.")
    if user["role"] != "admin" and website["user_id"] != user["id"]:
        raise WebsiteError("Website not found.")  # same message: don't reveal other customers' data
    return website


def add_website(conn: sqlite3.Connection, user: dict, url: str, attested: bool, *,
                resolver=None, ip: str | None = None) -> dict:
    if not attested:
        raise WebsiteError("You must confirm that you own the website or have written permission to scan it.")
    from .plans import check as plan_check
    plan_check(conn, user, "add_website")          # raises PlanLimitError
    try:
        kwargs = {"resolver": resolver} if resolver else {}
        target = validate_url(url, **kwargs)
    except UnsafeURLError as exc:
        raise WebsiteError(str(exc))
    if conn.execute("SELECT 1 FROM websites WHERE user_id=? AND url=?", (user["id"], target.url)).fetchone():
        raise WebsiteError("You have already added this website.")
    now = utcnow()
    cur = conn.execute(
        "INSERT INTO websites(user_id, url, hostname, attested, attestation_text, attested_at, "
        "verification_token, created_at) VALUES (?,?,?,?,?,?,?,?)",
        (user["id"], target.url, target.hostname, 1, ATTESTATION_TEXT, now,
         secrets.token_hex(16), now),
    )
    conn.commit()
    site = get_website(conn, user, cur.lastrowid)
    audit.log(conn, "website.add", user=user, target=f"website:{site['id']}",
              details={"url": site["url"], "attested_at": now, "attestation": ATTESTATION_TEXT}, ip=ip)
    return site


def get_website(conn: sqlite3.Connection, user: dict, website_id: int) -> dict:
    row = conn.execute("SELECT * FROM websites WHERE id = ?", (website_id,)).fetchone()
    return _check_owner(dict(row) if row else None, user)


def list_websites(conn: sqlite3.Connection, user: dict) -> list[dict]:
    if user["role"] == "admin":
        return rows(conn.execute(
            "SELECT w.*, u.email AS owner_email FROM websites w JOIN users u ON u.id=w.user_id ORDER BY w.id DESC"))
    return rows(conn.execute("SELECT * FROM websites WHERE user_id = ? ORDER BY id DESC", (user["id"],)))


def expected_value(site: dict) -> str:
    return f"shieldflow-verify={site['verification_token']}"


def _dns_txt_lookup(name: str) -> list[str]:
    import dns.resolver  # dnspython

    answers = dns.resolver.resolve(name, "TXT", lifetime=5)
    return [b"".join(r.strings).decode("utf-8", "replace") for r in answers]


def verify_website(conn: sqlite3.Connection, user: dict, website_id: int, method: str, *,
                   txt_lookup=_dns_txt_lookup, fetcher: SafeFetcher | None = None,
                   ip: str | None = None) -> bool:
    """Try to prove domain ownership. Returns True if verified."""
    site = get_website(conn, user, website_id)
    expected = expected_value(site)
    ok = False
    detail = ""
    if method == "dns":
        name = f"_shieldflow-verify.{site['hostname']}"
        try:
            records = txt_lookup(name)
            ok = any(r.strip() == expected for r in records)
            detail = f"{len(records)} TXT record(s) found at {name}"
        except Exception as exc:  # NXDOMAIN, timeout, etc.
            detail = f"DNS lookup failed for {name}: {type(exc).__name__}"
    elif method == "file":
        fetcher = fetcher or SafeFetcher(max_bytes=4096, max_redirects=2)
        res = fetcher.fetch(f"https://{site['hostname']}{WELL_KNOWN_PATH}")
        if res.response and res.response.status == 200:
            ok = expected in res.response.body.decode("utf-8", "replace")
            detail = "file found" + ("" if ok else " but token did not match")
        else:
            detail = res.error or (f"HTTP {res.response.status}" if res.response else "not found")
    else:
        raise WebsiteError("Unknown verification method.")
    if ok:
        conn.execute("UPDATE websites SET verified=1, verified_method=?, verified_at=? WHERE id=?",
                     (method, utcnow(), website_id))
        conn.commit()
    audit.log(conn, "website.verify", user=user, target=f"website:{website_id}",
              details={"method": method, "success": ok, "detail": detail}, ip=ip)
    return ok


# ---------------- Phase 2: schedules and deletion ----------------

SCHEDULES = {"off": None, "daily": 1, "weekly": 7}


def set_schedule(conn: sqlite3.Connection, user: dict, website_id: int, schedule: str,
                 ip: str | None = None) -> dict:
    """Turn automatic re-scans on (daily/weekly) or off. The first one is due right away."""
    from datetime import datetime, timezone

    if schedule not in SCHEDULES:
        raise WebsiteError("Schedule must be off, daily or weekly.")
    site = get_website(conn, user, website_id)
    if schedule != "off":
        from .plans import check as plan_check
        plan_check(conn, user, "schedule", owner_id=site["user_id"], value=schedule)
    next_at = None if schedule == "off" else datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    conn.execute("UPDATE websites SET schedule=?, next_scan_at=? WHERE id=?", (schedule, next_at, site["id"]))
    conn.commit()
    audit.log(conn, "website.schedule", user=user, target=f"website:{website_id}", details={"schedule": schedule}, ip=ip)
    return get_website(conn, user, website_id)


def delete_website(conn: sqlite3.Connection, user: dict, website_id: int, confirm_hostname: str,
                   ip: str | None = None) -> None:
    """Delete a website and its scan data. The customer must type the host name to confirm.
    The audit log keeps a record that it happened. Risks in the register are kept (unlinked)."""
    site = get_website(conn, user, website_id)
    if (confirm_hostname or "").strip().lower() != site["hostname"]:
        raise WebsiteError(f"To confirm, type the website name exactly: {site['hostname']}")
    scan_ids = [r[0] for r in conn.execute("SELECT id FROM scans WHERE website_id=?", (website_id,))]
    vuln_ids = [r[0] for r in conn.execute("SELECT id FROM vulnerabilities WHERE website_id=?", (website_id,))]
    q = lambda ids: ",".join("?" * len(ids))
    with conn:  # one transaction: all or nothing
        if vuln_ids:
            conn.execute(f"DELETE FROM vuln_history WHERE vuln_id IN ({q(vuln_ids)})", vuln_ids)
        conn.execute("DELETE FROM vulnerabilities WHERE website_id=?", (website_id,))
        conn.execute("UPDATE risks SET website_id=NULL WHERE website_id=?", (website_id,))
        conn.execute("DELETE FROM approvals WHERE website_id=?", (website_id,))
        run_ids = [r[0] for r in conn.execute("SELECT id FROM workflow_runs WHERE website_id=?", (website_id,))]
        conn.execute("DELETE FROM threat_matches WHERE website_id=?", (website_id,))
        if run_ids:
            conn.execute(f"DELETE FROM agent_messages WHERE run_id IN ({q(run_ids)})", run_ids)
            conn.execute(f"DELETE FROM workflow_stages WHERE run_id IN ({q(run_ids)})", run_ids)
            conn.execute(f"DELETE FROM report_summaries WHERE run_id IN ({q(run_ids)})", run_ids)
            conn.execute(f"DELETE FROM workflow_runs WHERE id IN ({q(run_ids)})", run_ids)
        if scan_ids:
            conn.execute(f"DELETE FROM report_summaries WHERE scan_id IN ({q(scan_ids)})", scan_ids)
            conn.execute(f"DELETE FROM approvals WHERE scan_id IN ({q(scan_ids)})", scan_ids)
            conn.execute(f"DELETE FROM agent_runs WHERE scan_id IN ({q(scan_ids)})", scan_ids)
            conn.execute(f"DELETE FROM reports WHERE scan_id IN ({q(scan_ids)})", scan_ids)
        conn.execute("DELETE FROM findings WHERE website_id=?", (website_id,))
        conn.execute("DELETE FROM scans WHERE website_id=?", (website_id,))
        conn.execute("DELETE FROM email_findings WHERE website_id=?", (website_id,))
        conn.execute("DELETE FROM email_checks WHERE website_id=?", (website_id,))
        conn.execute("DELETE FROM websites WHERE id=?", (website_id,))
    audit.log(conn, "website.delete", user=user, target=f"website:{website_id}",
              details={"url": site["url"], "owner_id": site["user_id"], "scans_deleted": len(scan_ids)}, ip=ip)
