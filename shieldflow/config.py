"""Settings, read from environment variables (never hard-coded secrets).

On Replit you set these in the "Secrets" tool. Locally you can copy
.env.example to .env and edit it.
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

try:  # python-dotenv is optional; it just loads a local .env file if present.
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

BASE_DIR = Path(__file__).resolve().parent.parent


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class Settings:
    database_path: str
    admin_email: str
    admin_password: str
    secret_key: str
    session_hours: int
    scans_per_window: int
    scan_window_minutes: int
    site_cooldown_seconds: int
    monthly_expenses_cad_cents: int
    scanner_user_agent: str


def _load_or_create_secret(data_dir: Path) -> str:
    """Use SECRET_KEY from the environment; otherwise create a random one
    once and keep it in data/secret_key.txt (git-ignored)."""
    env_value = os.environ.get("SECRET_KEY", "").strip()
    if env_value:
        return env_value
    data_dir.mkdir(parents=True, exist_ok=True)
    key_file = data_dir / "secret_key.txt"
    if key_file.exists():
        return key_file.read_text().strip()
    key = secrets.token_urlsafe(48)
    key_file.write_text(key)
    try:
        os.chmod(key_file, 0o600)
    except OSError:  # pragma: no cover - some hosts do not allow chmod
        pass
    return key


def get_settings() -> Settings:
    """Read settings fresh every time (makes testing easy)."""
    db_path = os.environ.get("DATABASE_PATH", str(BASE_DIR / "data" / "shieldflow.db"))
    data_dir = Path(db_path).resolve().parent
    expenses = os.environ.get("MONTHLY_EXPENSES_CAD", "0")
    try:
        expenses_cents = int(round(float(expenses) * 100))
    except ValueError:
        expenses_cents = 0
    return Settings(
        database_path=db_path,
        admin_email=os.environ.get("ADMIN_EMAIL", "").strip().lower(),
        admin_password=os.environ.get("ADMIN_PASSWORD", ""),
        secret_key=_load_or_create_secret(data_dir),
        session_hours=_int("SESSION_HOURS", 8),
        scans_per_window=_int("SCANS_PER_WINDOW", 5),
        scan_window_minutes=_int("SCAN_WINDOW_MINUTES", 60),
        site_cooldown_seconds=_int("SITE_COOLDOWN_SECONDS", 300),
        monthly_expenses_cad_cents=expenses_cents,
        scanner_user_agent=os.environ.get(
            "SCANNER_USER_AGENT",
            "ShieldFlowAI-SafeScanner/0.1 (+passive security check; authorized by site owner)",
        ),
    )
