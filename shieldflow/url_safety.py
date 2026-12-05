"""Strict URL validation - stops the scanner from being abused (SSRF).

Rules (all must pass):
  * only http:// or https://
  * no username/password inside the URL
  * only the normal ports 80 and 443
  * a real domain name (raw IP addresses are refused, including tricks such as
    2130706433, 0x7f000001, 0177.0.0.1 or 127.1 that all mean 127.0.0.1)
  * no localhost / .local / .internal / cloud-metadata names
  * EVERY address the domain resolves to (IPv4 and IPv6) must be public
    internet space - private, loopback, link-local, reserved, multicast,
    carrier-grade NAT and metadata addresses are rejected.
The scanner calls this again for every redirect hop.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Callable, Iterable
from urllib.parse import urlsplit, urlunsplit

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443}
MAX_URL_LENGTH = 2048
BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".home.arpa",
                         ".lan", ".intranet", ".corp", ".private")
BLOCKED_HOSTS = {"localhost", "metadata", "metadata.google.internal", "instance-data",
                 "kubernetes.default", "broadcasthost"}
LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
# Anything made only of digits/hex/dots/x could be a disguised IP address.
NUMERIC_HOST_RE = re.compile(r"^[0-9a-fx.]+$")

Resolver = Callable[[str, int], Iterable[str]]


class UnsafeURLError(ValueError):
    """The URL is not allowed to be scanned."""


@dataclass
class ValidatedURL:
    url: str            # normalised URL
    scheme: str
    hostname: str       # ASCII (IDNA) host name
    port: int
    path: str           # path + query (no fragment)
    addresses: list[str] = field(default_factory=list)  # public IPs it resolves to


def default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def is_public_ip(ip_text: str) -> bool:
    """True only for normal public internet addresses."""
    try:
        ip = ipaddress.ip_address(ip_text.split("%")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        # IPv4 hidden inside IPv6 (::ffff:10.0.0.1, 6to4, NAT64 well-known prefix)
        if ip.ipv4_mapped is not None:
            return is_public_ip(str(ip.ipv4_mapped))
        if ip.sixtofour is not None:
            return is_public_ip(str(ip.sixtofour))
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            return is_public_ip(str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))
        if ip.teredo is not None:
            return False
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified or not ip.is_global):
        return False
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
        return False  # carrier-grade NAT (also covers some cloud metadata, e.g. 100.100.100.200)
    return True


def _looks_like_ip(host: str) -> bool:
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h.split("%")[0])
        return True
    except ValueError:
        pass
    if NUMERIC_HOST_RE.match(host):
        try:  # inet_aton accepts decimal, hex, octal and short forms
            socket.inet_aton(host)
            return True
        except OSError:
            pass
        # all-numeric labels (e.g. "1.2.3.4.5") are never a valid public domain
        if all(part.isdigit() for part in host.split(".") if part):
            return True
    return False


def validate_url(raw_url: str, *, resolver: Resolver | None = default_resolver,
                 resolve: bool = True) -> ValidatedURL:
    """Return a ValidatedURL or raise UnsafeURLError with a plain-language reason."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise UnsafeURLError("Please enter a website address.")
    url = raw_url.strip()
    if len(url) > MAX_URL_LENGTH:
        raise UnsafeURLError("The address is too long.")
    if any(c in url for c in "\r\n\t\\ ") or any(ord(c) < 32 for c in url):
        raise UnsafeURLError("The address contains invalid characters.")
    if "://" not in url:
        url = "https://" + url  # friendly default for "example.com"

    try:
        parts = urlsplit(url)
    except ValueError:
        raise UnsafeURLError("The address could not be understood.")

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeURLError("Only http:// and https:// addresses are allowed.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise UnsafeURLError("Addresses containing a username or password are not allowed.")
    try:
        port = parts.port
    except ValueError:
        raise UnsafeURLError("The port number is invalid.")
    if port is None:
        port = 443 if scheme == "https" else 80
    if port not in ALLOWED_PORTS:
        raise UnsafeURLError("Only the standard web ports 80 and 443 are allowed.")

    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise UnsafeURLError("The address has no domain name.")
    if _looks_like_ip(host):
        raise UnsafeURLError("Raw IP addresses are not allowed - please use the website's domain name.")
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise UnsafeURLError("The domain name is invalid.")
    labels = ascii_host.split(".")
    if len(labels) < 2 or len(ascii_host) > 253 or not all(LABEL_RE.match(l) for l in labels):
        raise UnsafeURLError("Please enter a full public domain name, like example.com.")
    if labels[-1].isdigit():
        raise UnsafeURLError("The domain name is invalid.")
    if ascii_host in BLOCKED_HOSTS or ascii_host.endswith(BLOCKED_HOST_SUFFIXES):
        raise UnsafeURLError("Internal or local addresses are not allowed.")

    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    netloc = ascii_host if default_port else f"{ascii_host}:{port}"
    normalized = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))

    result = ValidatedURL(url=normalized, scheme=scheme, hostname=ascii_host, port=port, path=path)
    if resolve:
        try:
            addresses = list(resolver(ascii_host, port)) if resolver else []
        except (socket.gaierror, OSError, UnicodeError):
            raise UnsafeURLError("The domain name could not be found (DNS lookup failed).")
        if not addresses:
            raise UnsafeURLError("The domain name could not be found (DNS lookup failed).")
        bad = [a for a in addresses if not is_public_ip(a)]
        if bad:
            raise UnsafeURLError(
                "This domain points to a private or internal network address, so it cannot be scanned."
            )
        result.addresses = addresses
    return result
