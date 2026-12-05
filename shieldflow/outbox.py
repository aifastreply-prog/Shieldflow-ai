"""Outbox (Phase 5): what happens AFTER a person approves an email.

* Default: SIMULATED. The approved message is stored in the outbox with status 'simulated' and is NOT
  sent to anyone. The app shows it clearly as "not sent".
* Real sending happens only if the admin sets ALL of these environment variables:
    EMAIL_SENDING_ENABLED=true, SMTP_HOST, SMTP_PORT (default 587), SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM
  and even then only for an item a person approved in the Approvals queue. One recipient per message,
  a daily cap (EMAIL_MAX_PER_DAY, default 50), STARTTLS required.
* Nothing is ever sent automatically.
"""
from __future__ import annotations

import json
import os
import re
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from . import audit
from .db import rows, utcnow

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


class OutboxError(Exception):
    pass


def sending_enabled() -> bool:
    return (os.environ.get("EMAIL_SENDING_ENABLED", "false").strip().lower() == "true"
            and bool(os.environ.get("SMTP_HOST")) and bool(os.environ.get("SMTP_FROM")))


def mode_label() -> str:
    return ("REAL email sending is ON (only after approval)" if sending_enabled()
            else "Simulated outbox - approved emails are recorded here but NOT sent")


def _smtp_send(to: str, subject: str, body: str, attachment: tuple[str, bytes, str] | None) -> None:
    msg = EmailMessage()
    msg["From"] = os.environ["SMTP_FROM"]
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    if attachment:
        name, data, mime = attachment
        main, sub = mime.split("/")
        msg.add_attachment(data, maintype=main, subtype=sub, filename=name)
    port = int(os.environ.get("SMTP_PORT", "587"))
    with smtplib.SMTP(os.environ["SMTP_HOST"], port, timeout=20) as s:
        s.starttls(context=ssl.create_default_context())
        if os.environ.get("SMTP_USERNAME"):
            s.login(os.environ["SMTP_USERNAME"], os.environ.get("SMTP_PASSWORD", ""))
        s.send_message(msg)


def deliver_approved(conn, approver: dict, approval_row) -> str:
    """Called only from workflow._execute_approved after a person approved an email_draft / deliver_report."""
    payload = json.loads(approval_row["payload"] or "{}")
    to = (payload.get("to") or "").strip()
    subject = (payload.get("subject") or "").strip()
    body = payload.get("body") or ""
    if not EMAIL_RE.match(to) or any(c in to + subject for c in "\r\n"):
        raise OutboxError("The recipient or subject is not valid.")
    if conn.execute("SELECT 1 FROM outbox WHERE approval_id=?", (approval_row["id"],)).fetchone():
        return "already in the outbox"
    report_id = payload.get("report_id")
    attachment = None
    if report_id:
        r = conn.execute("SELECT * FROM generated_reports WHERE id=? AND user_id=?", (report_id, approval_row["user_id"])).fetchone()
        if not r:
            raise OutboxError("The report to attach no longer exists.")
        from .analytics import filename
        attachment = (filename(dict(r)), bytes(r["content"]), "application/pdf" if r["format"] == "pdf" else "text/csv")
    status, detail = "simulated", "Not sent - simulated outbox (EMAIL_SENDING_ENABLED is off)."
    if sending_enabled():
        cap = int(os.environ.get("EMAIL_MAX_PER_DAY", "50"))
        since = (datetime.now(timezone.utc) - timedelta(days=1)).replace(microsecond=0).isoformat()
        sent = conn.execute("SELECT COUNT(*) FROM outbox WHERE status='sent' AND created_at>=?", (since,)).fetchone()[0]
        if sent >= cap:
            status, detail = "failed", f"Daily sending cap reached ({cap}). Not sent."
        else:
            try:
                _smtp_send(to, subject, body, attachment)
                status, detail = "sent", f"Sent via {os.environ['SMTP_HOST']} after approval."
            except Exception as exc:   # network/auth problems are recorded, never retried automatically
                status, detail = "failed", f"Sending failed: {str(exc)[:200]}"
    conn.execute("INSERT INTO outbox(user_id, approval_id, to_email, subject, body, report_id, status, detail, approved_by, "
                 "created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                 (approval_row["user_id"], approval_row["id"], to, subject[:300], body[:20000], report_id, status, detail,
                  approver["id"], utcnow()))
    conn.commit()
    audit.log(conn, f"outbox.{status}", user=approver, target=f"approval:{approval_row['id']}",
              details={"to_domain": to.split("@")[-1], "report_id": report_id})
    return {"simulated": "approved - placed in the outbox as SIMULATED (not sent; real sending is off)",
            "sent": f"approved and sent to {to}",
            "failed": f"approved but not sent: {detail}"}[status]


def list_outbox(conn, user, limit: int = 100) -> list[dict]:
    sql = ("SELECT o.id, o.user_id, u.email AS owner_email, o.to_email, o.subject, o.body, o.report_id, o.status, o.detail, "
           "o.created_at FROM outbox o JOIN users u ON u.id=o.user_id")
    if user["role"] == "admin":
        return rows(conn.execute(sql + " ORDER BY o.id DESC LIMIT ?", (limit,)))
    return rows(conn.execute(sql + " WHERE o.user_id=? ORDER BY o.id DESC LIMIT ?", (user["id"], limit)))
