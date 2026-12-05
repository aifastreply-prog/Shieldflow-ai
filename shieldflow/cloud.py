"""Cloud Security (Phase 5): passive, credential-free posture review.

What works today:
1. A posture QUESTIONNAIRE (MFA, public buckets, backups, logging, ...). Answers are self-reported,
   stored per customer, scored, and turned into plain-language recommendations.
2. An OPTIONAL check of a PUBLIC storage URL the customer owns (AWS S3, Google Cloud Storage, Azure Blob,
   DigitalOcean Spaces, Cloudflare R2 public URL). ShieldFlow sends ONE anonymous GET through the same
   SSRF-safe fetcher used for website scans (private/internal IPs blocked, every redirect re-checked,
   timeouts, size cap) and reports whether anyone on the internet can LIST the bucket's files.
   It never tries to read, download, write or delete objects, never guesses bucket names and never
   uses credentials.

What does NOT exist (labelled "Coming soon" in the app):
* Connecting a cloud account through its API (AWS/GCP/Azure read-only roles). ShieldFlow never asks
  for, accepts or stores cloud access keys or passwords.
"""
from __future__ import annotations

import json
import re
import sqlite3
from urllib.parse import urlsplit, urlunsplit

from . import audit, plans
from .db import rows, utcnow
from .url_safety import UnsafeURLError, validate_url

COMING_SOON = ("Connect a cloud account (AWS / Google Cloud / Azure read-only API) - Coming soon. "
               "ShieldFlow never asks for or stores cloud keys or passwords.")
ANSWERS = ("yes", "no", "unsure", "na")
WEIGHT = {"critical": 3, "high": 2, "medium": 1}

# (id, area, question, severity if not 'yes', recommendation)
QUESTIONS = [
    ("mfa_admin", "Identity", "Is multi-factor authentication (MFA) on for every admin / root / owner cloud login?",
     "critical", "Turn on MFA for all admin and root/owner accounts today (an authenticator app or security key)."),
    ("root_unused", "Identity", "Is the root / owner account kept for emergencies only (not used day to day)?",
     "high", "Create named admin users and lock the root/owner account away with MFA."),
    ("least_privilege", "Identity", "Do you review who has access at least every 3 months and remove what isn't needed?",
     "medium", "Review cloud users and roles quarterly; give people only the access they need."),
    ("offboarding", "Identity", "Is cloud access removed the same day someone leaves?",
     "high", "Add 'remove cloud access' to your leaver checklist."),
    ("keys_safe", "Identity", "Are access keys/secrets kept out of code and rotated (no long-lived keys in Git)?",
     "high", "Move secrets to environment variables or a secrets manager; rotate any key that was in code."),
    ("public_buckets_reviewed", "Storage", "Are all storage buckets private unless they must be public, reviewed in the last 90 days?",
     "critical", "Turn on 'block public access' (or the provider's equivalent) and review bucket permissions."),
    ("encryption_at_rest", "Storage", "Is encryption at rest switched on for storage and databases?",
     "medium", "Enable default encryption for buckets, disks and databases."),
    ("backups_enabled", "Resilience", "Are automatic backups on for important data and databases?",
     "critical", "Enable automated backups/snapshots with a retention period that fits your business."),
    ("backups_tested", "Resilience", "Have you tested restoring from a backup in the last 6 months?",
     "high", "Do a test restore and write down how long it took."),
    ("logging_enabled", "Detection", "Are audit logs on (e.g. AWS CloudTrail, Google Cloud Audit Logs, Azure Activity Log) and kept 90+ days?",
     "high", "Turn on account-wide audit logging and keep logs at least 90 days."),
    ("alerts", "Detection", "Do you get alerts for unusual logins, new admin users or billing spikes?",
     "medium", "Set up billing alerts and alerts for root/admin logins."),
    ("network_exposed", "Network", "Are databases, SSH and RDP closed to the whole internet (not open to 0.0.0.0/0)?",
     "critical", "Restrict admin ports and databases to known IPs or a VPN."),
    ("patching", "Workloads", "Are servers, containers and images patched at least monthly?",
     "medium", "Schedule monthly patching or use managed services."),
    ("training", "People", "Has everyone with cloud access had security awareness training this year?",
     "medium", "Run a short yearly security awareness session (phishing, passwords, MFA)."),
]
QIDS = [q[0] for q in QUESTIONS]

# Public storage endpoints we are willing to check (HTTPS only). Anything else is refused.
PROVIDERS = [
    ("AWS S3", re.compile(r"^(?:[a-z0-9.\-]+\.)?s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com$")),
    ("Google Cloud Storage", re.compile(r"^(?:[a-z0-9.\-_]+\.)?storage\.googleapis\.com$")),
    ("Azure Blob Storage", re.compile(r"^[a-z0-9]+\.blob\.core\.windows\.net$")),
    ("DigitalOcean Spaces", re.compile(r"^(?:[a-z0-9\-]+\.)?[a-z0-9]+\.digitaloceanspaces\.com$")),
    ("Cloudflare R2 (public)", re.compile(r"^[a-z0-9\-]+\.r2\.dev$")),
]
LISTING_MARKERS = (b"<ListBucketResult", b"<EnumerationResults", b'"kind": "storage#objects"', b"<ListAllMyBucketsResult")
DENIED_MARKERS = (b"AccessDenied", b"AuthenticationFailed", b"PublicAccessNotPermitted", b"AuthorizationPermissionMismatch",
                  b"AllAccessDisabled", b"ResourceNotFound")
CHECK_TEXT = "I own this storage (or have written permission from its owner) to check whether it is publicly listable."


class CloudError(Exception):
    pass


def default_fetcher():
    from .scanner import SafeFetcher
    return SafeFetcher(max_redirects=3)


def _owner(user, owner_id):
    if owner_id is None or int(owner_id) == user["id"]:
        return user["id"]
    if user["role"] != "admin":
        raise CloudError("Not found.")
    return int(owner_id)


# ---------------- questionnaire ----------------

def score_answers(answers: dict) -> dict:
    got = total = 0
    gaps = []
    for qid, area, text, sev, rec in QUESTIONS:
        a = answers.get(qid, "unsure")
        if a == "na":
            continue
        total += WEIGHT[sev]
        if a == "yes":
            got += WEIGHT[sev]
        else:
            gaps.append({"question_id": qid, "area": area, "question": text, "answer": a,
                         "severity": sev, "recommendation": rec})
    order = {"critical": 0, "high": 1, "medium": 2}
    gaps.sort(key=lambda g: order[g["severity"]])
    score = round(100 * got / total) if total else 0
    return {"score": score, "level": "Good" if score >= 80 else "Needs work" if score >= 50 else "At risk",
            "gaps": gaps, "answered": sum(1 for q in QIDS if answers.get(q) in ANSWERS)}


def save_assessment(conn: sqlite3.Connection, user: dict, answers: dict, *, provider: str = "",
                    owner_id: int | None = None, ip: str | None = None) -> dict:
    uid = _owner(user, owner_id)
    if not conn.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
        raise CloudError("Customer not found.")
    clean = {}
    for k, v in (answers or {}).items():
        if k not in QIDS:
            raise CloudError(f"Unknown question: {k}")
        if v not in ANSWERS:
            raise CloudError("Answers must be yes, no, unsure or na.")
        clean[k] = v
    if not clean:
        raise CloudError("Answer at least one question.")
    for bad in ("key", "secret", "password", "token"):
        if bad in (provider or "").lower():
            raise CloudError("Just name the provider (e.g. 'AWS'). Never enter keys or passwords here.")
    res = score_answers(clean)
    cur = conn.execute("INSERT INTO cloud_assessments(user_id, provider, answers, score, created_by, created_at) "
                       "VALUES (?,?,?,?,?,?)", (uid, (provider or "").strip()[:40], json.dumps(clean), res["score"],
                                                user["id"], utcnow()))
    conn.commit()
    audit.log(conn, "cloud.assessment_saved", user=user, target=f"cloud_assessment:{cur.lastrowid}",
              details={"score": res["score"], "owner_id": uid}, ip=ip)
    return {"id": cur.lastrowid, **res}


def latest_assessment(conn, user, owner_id: int | None = None) -> dict | None:
    uid = _owner(user, owner_id)
    r = conn.execute("SELECT * FROM cloud_assessments WHERE user_id=? ORDER BY id DESC LIMIT 1", (uid,)).fetchone()
    if not r:
        return None
    answers = json.loads(r["answers"])
    return {"id": r["id"], "provider": r["provider"], "created_at": r["created_at"], "answers": answers,
            **score_answers(answers)}


def assessment_history(conn, user, owner_id: int | None = None) -> list[dict]:
    uid = _owner(user, owner_id)
    return rows(conn.execute("SELECT id, provider, score, created_at FROM cloud_assessments WHERE user_id=? ORDER BY id",
                             (uid,)))


# ---------------- public storage URL check ----------------

def classify_storage_url(raw: str) -> tuple[str, str]:
    """Return (normalised_url, provider) or raise CloudError. Does NOT touch the network."""
    raw = (raw or "").strip()
    if not raw.lower().startswith("https://"):
        raise CloudError("Use the full https:// address of your bucket or container.")
    try:
        v = validate_url(raw, resolve=False)
    except UnsafeURLError as exc:
        raise CloudError(str(exc))
    for name, rx in PROVIDERS:
        if rx.match(v.hostname):
            url = v.url
            if name == "Azure Blob Storage":
                parts = urlsplit(url)
                segs = [s for s in parts.path.split("/") if s]
                if len(segs) == 1 and "comp=list" not in parts.query:
                    url = urlunsplit((parts.scheme, parts.netloc, "/" + segs[0], "restype=container&comp=list", ""))
            return url, name
    raise CloudError("Only public storage addresses are checked: AWS S3 (*.amazonaws.com), Google Cloud Storage "
                     "(storage.googleapis.com), Azure Blob (*.blob.core.windows.net), DigitalOcean Spaces or "
                     "Cloudflare R2 (*.r2.dev).")


def interpret(status: int | None, body: bytes, error: str | None) -> tuple[str, str, str]:
    """(result, severity, plain-language detail)"""
    if error:
        return "error", "info", f"Could not check: {error}"
    body = body or b""
    if status == 200 and any(m in body for m in LISTING_MARKERS):
        return ("public_listing", "critical",
                "Anyone on the internet can LIST the files in this storage. Turn on 'block public access' / make the "
                "bucket private unless this is intentional, then check what was exposed.")
    if status in (401, 403) or any(m in body for m in DENIED_MARKERS):
        return "not_public", "info", "Good: anonymous listing is refused (access denied)."
    if status == 404:
        return "not_found", "info", "Nothing found at this address (check the bucket/container name)."
    if status == 200:
        return ("public_object", "low",
                "The address is publicly readable but does not show a file listing. Fine for a public website or "
                "file; make sure nothing private is stored there.")
    return "error", "info", f"Unexpected response (HTTP {status}); no conclusion."


def check_storage_url(conn: sqlite3.Connection, user: dict, url: str, *, attested: bool, fetcher=None,
                      ip: str | None = None) -> dict:
    if not attested:
        raise CloudError("Please confirm you own this storage or have written permission to check it.")
    norm, provider = classify_storage_url(url)
    plans.check(conn, user, "cloud_check")
    fetcher = fetcher or default_fetcher()
    res = fetcher.fetch(norm)        # SSRF-safe: validates DNS answers + every redirect hop
    status = res.response.status if res.response else None
    body = res.response.body if res.response else b""
    error = res.error
    if not error and res.final_url:
        host = urlsplit(res.final_url).hostname or ""
        if not any(rx.match(host) for _, rx in PROVIDERS):
            error = "the address redirected away from the storage provider; not checked further"
    result, severity, detail = interpret(status, body, error)
    cur = conn.execute(
        "INSERT INTO cloud_storage_checks(user_id, url, provider, attestation_text, result, severity, http_status, detail, "
        "checked_by, checked_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (user["id"], norm, provider, CHECK_TEXT, result, severity, status, detail, user["id"], utcnow()))
    conn.commit()
    audit.log(conn, "cloud.storage_checked", user=user, target=norm, details={"result": result, "status": status}, ip=ip)
    return {"id": cur.lastrowid, "url": norm, "provider": provider, "result": result, "severity": severity,
            "http_status": status, "detail": detail}


def list_storage_checks(conn, user, owner_id: int | None = None) -> list[dict]:
    uid = _owner(user, owner_id)
    return rows(conn.execute("SELECT id, url, provider, result, severity, http_status, detail, checked_at "
                             "FROM cloud_storage_checks WHERE user_id=? ORDER BY id DESC LIMIT 100", (uid,)))
