"""Safe, passive website checks.

What it does (like a normal visitor's browser would):
  * fetches ONE page (the URL you registered) with a GET request
  * follows at most 5 redirects, re-validating every hop with url_safety
  * connects only to the IP address that was validated (stops DNS tricks)
  * timeouts on every request and a 1 MB cap on how much it downloads
  * reads the TLS certificate and the HTTP response headers
What it NEVER does: exploits, password guessing, crawling other pages,
form submission, fuzzing, or anything that changes the website.
"""
from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter

from .url_safety import Resolver, UnsafeURLError, ValidatedURL, default_resolver, validate_url

MAX_REDIRECTS = 5
MAX_BYTES = 1_000_000
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 10
DEFAULT_UA = "ShieldFlowAI-SafeScanner/0.1 (+passive security check; authorized by site owner)"


@dataclass
class RawResponse:
    status: int
    headers: list[tuple[str, str]]   # keeps repeated headers such as Set-Cookie
    elapsed_ms: int
    body_size: int = 0
    body: bytes = b""                 # first part of the page (capped at max_bytes)

    def header(self, name: str) -> str | None:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return None

    def header_all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]


@dataclass
class FetchResult:
    start_url: str
    final_url: str | None = None
    response: RawResponse | None = None
    hops: list[dict] = field(default_factory=list)
    error: str | None = None


# A transport sends ONE request to an already-validated IP and returns RawResponse.
Transport = Callable[[ValidatedURL, str, dict, float, float, int], RawResponse]


class _PinnedHTTPSAdapter(HTTPAdapter):
    """Connects to a fixed IP but still checks the certificate for the real host name."""

    def __init__(self, hostname: str, **kwargs):
        self._hostname = hostname
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["server_hostname"] = self._hostname
        pool_kwargs["assert_hostname"] = self._hostname
        super().init_poolmanager(connections, maxsize, block, **pool_kwargs)


def requests_transport(target: ValidatedURL, ip: str, headers: dict, connect_timeout: float,
                       read_timeout: float, max_bytes: int) -> RawResponse:
    """Real network transport built on 'requests', pinned to the validated IP."""
    ip_host = f"[{ip}]" if ":" in ip else ip
    default_port = (target.scheme == "https" and target.port == 443) or (
        target.scheme == "http" and target.port == 80)
    netloc = ip_host if default_port else f"{ip_host}:{target.port}"
    url = f"{target.scheme}://{netloc}{target.path}"
    send_headers = dict(headers)
    send_headers["Host"] = target.hostname if default_port else f"{target.hostname}:{target.port}"
    with requests.Session() as s:
        s.trust_env = False  # ignore proxy env vars
        if target.scheme == "https":
            s.mount("https://", _PinnedHTTPSAdapter(target.hostname, max_retries=0))
        start = time.monotonic()
        resp = s.get(url, headers=send_headers, allow_redirects=False, stream=True,
                     timeout=(connect_timeout, read_timeout), verify=True)
        try:
            size = 0
            parts = []
            for chunk in resp.iter_content(chunk_size=16384):
                parts.append(chunk)
                size += len(chunk)
                if size >= max_bytes:
                    break  # stop downloading - we never need more than this
            elapsed = int((time.monotonic() - start) * 1000)
            raw_headers = list(resp.raw.headers.items()) if resp.raw is not None else list(resp.headers.items())
        finally:
            resp.close()
    return RawResponse(status=resp.status_code, headers=raw_headers, elapsed_ms=elapsed, body_size=size,
                       body=b"".join(parts)[:max_bytes])


class SafeFetcher:
    def __init__(self, *, resolver: Resolver = default_resolver, transport: Transport = requests_transport,
                 user_agent: str = DEFAULT_UA, max_redirects: int = MAX_REDIRECTS,
                 max_bytes: int = MAX_BYTES, connect_timeout: float = CONNECT_TIMEOUT,
                 read_timeout: float = READ_TIMEOUT):
        self.resolver = resolver
        self.transport = transport
        self.user_agent = user_agent
        self.max_redirects = max_redirects
        self.max_bytes = max_bytes
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout

    def fetch(self, url: str) -> FetchResult:
        result = FetchResult(start_url=url)
        current = url
        headers = {"User-Agent": self.user_agent, "Accept": "text/html,*/*;q=0.5",
                   "Accept-Encoding": "identity"}
        for hop in range(self.max_redirects + 1):
            try:
                target = validate_url(current, resolver=self.resolver)  # re-check EVERY hop
            except UnsafeURLError as exc:
                result.error = f"Blocked unsafe address at redirect step {hop}: {exc}" if hop else str(exc)
                result.hops.append({"url": current, "blocked": str(exc)})
                return result
            ip = target.addresses[0]
            try:
                resp = self.transport(target, ip, headers, self.connect_timeout,
                                      self.read_timeout, self.max_bytes)
            except requests.exceptions.SSLError as exc:
                result.error = f"TLS/SSL error: {_short(exc)}"
                result.hops.append({"url": target.url, "error": result.error})
                return result
            except requests.exceptions.Timeout:
                result.error = "The website did not respond in time (timeout)."
                result.hops.append({"url": target.url, "error": result.error})
                return result
            except (requests.exceptions.RequestException, OSError) as exc:
                result.error = f"Could not connect: {_short(exc)}"
                result.hops.append({"url": target.url, "error": result.error})
                return result
            result.hops.append({"url": target.url, "ip": ip, "status": resp.status,
                                "ms": resp.elapsed_ms})
            location = resp.header("Location")
            if resp.status in (301, 302, 303, 307, 308) and location:
                current = urljoin(target.url, location.strip())
                continue
            result.final_url = target.url
            result.response = resp
            return result
        result.error = f"Too many redirects (more than {self.max_redirects})."
        return result


def _short(exc: Exception) -> str:
    text = str(exc)
    return text if len(text) < 200 else text[:200] + "..."


# ---------------- TLS certificate ----------------

@dataclass
class CertInfo:
    valid: bool
    error: str | None = None
    not_after: datetime | None = None
    days_left: int | None = None
    issuer: str | None = None
    tls_version: str | None = None


def get_certificate(target: ValidatedURL, timeout: float = CONNECT_TIMEOUT) -> CertInfo:
    """Open a TLS connection to the validated IP and read the certificate."""
    ip = target.addresses[0]
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=target.hostname) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except ssl.SSLCertVerificationError as exc:
        return CertInfo(valid=False, error=exc.verify_message or str(exc))
    except (ssl.SSLError, OSError) as exc:
        return CertInfo(valid=False, error=_short(exc))
    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)
    issuer = ", ".join(f"{k}={v}" for part in cert.get("issuer", ()) for k, v in part
                       if k in ("organizationName", "commonName"))
    days = (not_after - datetime.now(timezone.utc)).days
    return CertInfo(valid=True, not_after=not_after, days_left=days, issuer=issuer, tls_version=version)
