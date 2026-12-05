"""Database setup shared by both front-ends (Streamlit and FastAPI).

Each request / page run opens its own short-lived SQLite connection
(SQLite connections should not be shared between threads).
"""
from __future__ import annotations

import sqlite3
import threading

from .auth import AuthError, ensure_admin
from .config import Settings, get_settings
from .db import connect, init_db

_lock = threading.Lock()
_ready_for: str | None = None
bootstrap_error: str | None = None


def bootstrap(settings: Settings | None = None) -> None:
    """Create tables and the first admin (from ADMIN_EMAIL / ADMIN_PASSWORD) once."""
    global _ready_for, bootstrap_error
    settings = settings or get_settings()
    with _lock:
        if _ready_for == settings.database_path:
            return
        conn = connect(settings.database_path)
        try:
            init_db(conn)
            bootstrap_error = None
            if not settings.admin_email or not settings.admin_password:
                bootstrap_error = "ADMIN_EMAIL / ADMIN_PASSWORD are not set, so no admin account was created."
            else:
                try:
                    ensure_admin(conn, settings.admin_email, settings.admin_password)
                except AuthError as exc:
                    bootstrap_error = f"Admin account not created: {exc}"
        finally:
            conn.close()
        _ready_for = settings.database_path


def get_conn(settings: Settings | None = None) -> sqlite3.Connection:
    settings = settings or get_settings()
    bootstrap(settings)
    return connect(settings.database_path)


def reset_for_tests() -> None:
    global _ready_for
    with _lock:
        _ready_for = None
