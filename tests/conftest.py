"""Shared test helpers. No test touches the real internet: DNS and HTTP are faked."""
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from shieldflow import auth, services  # noqa: E402
from shieldflow.config import get_settings  # noqa: E402
from shieldflow.db import connect, init_db  # noqa: E402
from shieldflow.scanner import CertInfo, RawResponse, SafeFetcher  # noqa: E402

PUBLIC_IP = "93.184.215.14"


def fake_resolver(table: dict):
    """Resolver that answers from a dict {hostname: [ips]}; unknown names fail."""
    import socket

    def resolve(host, port):
        if host not in table:
            raise socket.gaierror("not found")
        return table[host]
    return resolve


class FakeTransport:
    """Pretend web server. routes: {url: RawResponse}. Records every request."""

    def __init__(self, routes: dict):
        self.routes = routes
        self.calls = []

    def __call__(self, target, ip, headers, ct, rt, max_bytes):
        self.calls.append((target.url, ip, headers.get("User-Agent")))
        if target.url not in self.routes:
            raise ConnectionError("connection refused")
        resp = self.routes[target.url]
        if isinstance(resp, Exception):
            raise resp
        return resp


def resp(status=200, headers=None, ms=50):
    return RawResponse(status=status, headers=list((headers or {}).items()) if isinstance(headers, dict)
                       else list(headers or []), elapsed_ms=ms)


GOOD_HEADERS = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=()"),
    ("Server", "nginx"),
]


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    monkeypatch.setenv("ADMIN_EMAIL", "admin@shieldflow.test")
    monkeypatch.setenv("ADMIN_PASSWORD", "AdminPass12345")
    monkeypatch.setenv("SITE_COOLDOWN_SECONDS", "0")
    monkeypatch.setenv("SCHEDULER_ENABLED", "0")
    monkeypatch.setenv("EMAIL_DNS_MODE", "system")
    monkeypatch.setenv("THREAT_INTEL_ENABLED", "0")      # tests never download the real feed
    for var in ("LLM_PROVIDER", "LLM_API_KEY", "LLM_MODEL", "LLM_BASE_URL"):
        monkeypatch.delenv(var, raising=False)            # tests never call a real AI service
    services.reset_for_tests()
    auth.login_limiter._events.clear()
    yield
    services.reset_for_tests()


@pytest.fixture
def settings():
    return get_settings()


@pytest.fixture
def conn(settings):
    c = connect(settings.database_path)
    init_db(c)
    yield c
    c.close()


@pytest.fixture
def admin(conn):
    return auth.ensure_admin(conn, "admin@shieldflow.test", "AdminPass12345")


@pytest.fixture
def alice(conn):
    return auth.create_user(conn, "alice@example.ca", "AlicePass123", plan_code="starter")


@pytest.fixture
def bob(conn):
    return auth.create_user(conn, "bob@example.ca", "BobPassword1", plan_code="business")


@pytest.fixture
def good_site_fetcher():
    """A fake well-configured site at https://shop.example.ca/."""
    routes = {
        "https://shop.example.ca/": resp(200, GOOD_HEADERS),
        "http://shop.example.ca/": resp(301, [("Location", "https://shop.example.ca/")]),
    }
    transport = FakeTransport(routes)
    fetcher = SafeFetcher(resolver=fake_resolver({"shop.example.ca": [PUBLIC_IP]}), transport=transport)
    return fetcher, transport


def good_cert(_target):
    from datetime import datetime, timedelta, timezone
    return CertInfo(valid=True, not_after=datetime.now(timezone.utc) + timedelta(days=200), days_left=200,
                    issuer="organizationName=Test CA", tls_version="TLSv1.3")
