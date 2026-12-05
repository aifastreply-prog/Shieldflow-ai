"""Accounts, passwords, roles and sessions.

* Passwords are hashed with bcrypt (never stored in plain text).
* Two roles: 'admin' (business owner) and 'customer'.
* Session tokens are random; only a keyed hash (HMAC-SHA256) is stored, so a
  leaked database does not leak usable tokens.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

import bcrypt

from . import audit
from .db import utcnow
from .ratelimit import SlidingWindowLimiter

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
ROLES = ("admin", "customer")

# 5 failed logins per email in 15 minutes -> temporarily locked.
login_limiter = SlidingWindowLimiter(max_events=5, window_seconds=15 * 60)


class AuthError(Exception):
    """Login / registration problem with a user-friendly message."""


_DUMMY: list[str] = []


def _dummy_hash() -> str:
    if not _DUMMY:
        _DUMMY.append(bcrypt.hashpw(b"not-a-real-password", bcrypt.gensalt(rounds=12)).decode())
    return _DUMMY[0]


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode()


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode())
    except ValueError:
        return False


def validate_password(password: str) -> None:
    if len(password) < 10:
        raise AuthError("Password must be at least 10 characters.")
    if len(password.encode("utf-8")) > 72:
        raise AuthError("Password is too long (max 72 bytes).")
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        raise AuthError("Password must contain letters and numbers.")


def normalize_email(email: str) -> str:
    email = (email or "").strip().lower()
    if not EMAIL_RE.match(email) or len(email) > 254:
        raise AuthError("Please enter a valid email address.")
    return email


def public_user(row) -> dict:
    """User data that is safe to show (no password hash)."""
    d = dict(row)
    d.pop("password_hash", None)
    return d


def create_user(conn: sqlite3.Connection, email: str, password: str, *, role: str = "customer",
                full_name: str = "", company: str = "", plan_code: str | None = None,
                ip: str | None = None) -> dict:
    email = normalize_email(email)
    validate_password(password)
    if role not in ROLES:
        raise AuthError("Invalid role.")
    if plan_code and not conn.execute("SELECT 1 FROM plans WHERE code=?", (plan_code,)).fetchone():
        raise AuthError("Unknown plan.")
    if plan_code == "enterprise" and role == "customer":
        raise AuthError("Enterprise is a custom quote: pick another plan to start, then contact us. "
                        "An admin sets Enterprise pricing.")
    if conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
        raise AuthError("An account with this email already exists.")
    cur = conn.execute(
        "INSERT INTO users(email, password_hash, role, full_name, company, created_at) VALUES (?,?,?,?,?,?)",
        (email, hash_password(password), role, full_name.strip()[:120], company.strip()[:120], utcnow()),
    )
    user_id = cur.lastrowid
    if plan_code:
        # Phase 4: a 14-day free trial of the chosen plan starts (no card). Paying = checkout.
        from .billing import start_trial
        start_trial(conn, user_id, plan_code)
    conn.commit()
    user = get_user(conn, user_id)
    audit.log(conn, "user.register", user=user, target=f"user:{user_id}",
              details={"role": role, "plan": plan_code}, ip=ip)
    return user


def get_user(conn: sqlite3.Connection, user_id: int) -> dict | None:
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return public_user(row) if row else None


def ensure_admin(conn: sqlite3.Connection, email: str, password: str) -> dict | None:
    """Create the first admin from ADMIN_EMAIL / ADMIN_PASSWORD if missing."""
    if not email or not password:
        return None
    email = normalize_email(email)
    row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if row:
        return public_user(row)
    user = create_user(conn, email, password, role="admin", full_name="Administrator")
    audit.log(conn, "admin.bootstrap", user=user, target=f"user:{user['id']}")
    return user


def authenticate(conn: sqlite3.Connection, email: str, password: str, ip: str | None = None) -> dict:
    try:
        email = normalize_email(email)
    except AuthError:
        raise AuthError("Wrong email or password.")
    if login_limiter.is_blocked(email):
        audit.log(conn, "auth.login_locked", email=email, ip=ip)
        raise AuthError("Too many failed attempts. Please wait 15 minutes and try again.")
    row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not row or not row["is_active"] or not verify_password(password, row["password_hash"]):
        if not row:
            # Spend similar time as a real check so attackers can't tell which emails exist.
            verify_password(password, _dummy_hash())
        login_limiter.hit(email)
        audit.log(conn, "auth.login_failed", email=email, ip=ip)
        raise AuthError("Wrong email or password.")
    login_limiter.reset(email)
    conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (utcnow(), row["id"]))
    conn.commit()
    user = public_user(row)
    audit.log(conn, "auth.login", user=user, ip=ip)
    return user


def change_password(conn: sqlite3.Connection, user: dict, current: str, new: str,
                    ip: str | None = None) -> None:
    row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],)).fetchone()
    if not row or not verify_password(current, row["password_hash"]):
        raise AuthError("Current password is wrong.")
    validate_password(new)
    if new == current:
        raise AuthError("The new password must be different.")
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new), user["id"]))
    conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (user["id"],))  # log out API sessions
    conn.commit()
    audit.log(conn, "auth.password_changed", user=user, ip=ip)


# ---------------- sessions (used by the API) ----------------

def _token_hash(token: str, secret_key: str) -> str:
    return hmac.new(secret_key.encode(), token.encode(), hashlib.sha256).hexdigest()


def create_session(conn: sqlite3.Connection, user: dict, secret_key: str, hours: int = 8) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    conn.execute(
        "INSERT INTO sessions(user_id, token_hash, created_at, expires_at) VALUES (?,?,?,?)",
        (user["id"], _token_hash(token, secret_key), now.isoformat(),
         (now + timedelta(hours=hours)).isoformat()),
    )
    conn.commit()
    return token


def user_from_token(conn: sqlite3.Connection, token: str, secret_key: str) -> dict | None:
    if not token:
        return None
    row = conn.execute(
        "SELECT s.expires_at, s.revoked, u.* FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ?",
        (_token_hash(token, secret_key),),
    ).fetchone()
    if not row or row["revoked"] or not row["is_active"]:
        return None
    if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
        return None
    d = public_user(row)
    d.pop("expires_at", None)
    d.pop("revoked", None)
    return d


def revoke_session(conn: sqlite3.Connection, token: str, secret_key: str) -> None:
    conn.execute("UPDATE sessions SET revoked = 1 WHERE token_hash = ?", (_token_hash(token, secret_key),))
    conn.commit()


def require_admin(user: dict) -> None:
    if not user or user.get("role") != "admin":
        raise PermissionError("Admin access required.")
