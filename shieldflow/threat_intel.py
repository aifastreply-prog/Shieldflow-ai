"""Threat Intelligence: CISA Known Exploited Vulnerabilities (KEV) catalog.

* Free public JSON feed, no key: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
* Cached on disk for 24 hours (data/kev_cache.json) so we don't download 2 MB every time.
* Matching is by SOFTWARE NAME seen in the website's response headers (e.g. "Server: Apache/2.4.41").
  KEV does not list affected version ranges, so a match means "this product has actively
  exploited vulnerabilities - check your version", NOT "your site is vulnerable". We say so.
* If the feed can't be downloaded and there is no cache: "feed unavailable" (never invented).
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.request
from pathlib import Path
from typing import Callable

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE_TTL = 24 * 3600

# header token -> (vendor keywords, product keywords) matched against KEV vendorProject/product (lowercase)
SOFTWARE_MAP = {
    "apache": (["apache"], ["http server"]),
    "nginx": (["nginx", "f5"], ["nginx"]),
    "microsoft-iis": (["microsoft"], ["internet information services"]),
    "php": (["php"], ["php", "fastcgi process manager"]),
    "openssl": (["openssl"], ["openssl"]),
    "tomcat": (["apache"], ["tomcat"]),
    "asp.net": (["microsoft"], ["asp.net", ".net framework"]),
    "wordpress": (["wordpress"], ["wordpress"]),
    "drupal": (["drupal"], ["drupal"]),
    "jetty": (["eclipse"], ["jetty"]),
    "litespeed": (["litespeed"], ["litespeed"]),
    "express": (["express", "expressjs"], ["express"]),
    "joomla": (["joomla"], ["joomla"]),
}
TOKEN_RE = re.compile(r"\b(apache|nginx|microsoft-iis|php|openssl|tomcat|asp\.net|wordpress|drupal|jetty|litespeed|"
                      r"express|joomla)(?:[/ ]v?([\d.]+))?", re.I)


class FeedUnavailable(Exception):
    pass


def _download(url: str = KEV_URL, timeout: float = 20) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "ShieldFlowAI-ThreatIntel/0.3"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read(20_000_000))


def cache_path() -> Path:
    db = os.environ.get("DATABASE_PATH") or str(Path(__file__).resolve().parent.parent / "data" / "x.db")
    return Path(db).resolve().parent / "kev_cache.json"


def load_kev(fetch: Callable[[], dict] | None = None, *, now: float | None = None) -> tuple[dict, str]:
    """Return (catalog, source) where source is 'live', 'cache' or 'stale cache'. Raises FeedUnavailable."""
    now = now or time.time()
    path = cache_path()
    cached = None
    if path.exists():
        try:
            cached = json.loads(path.read_text())
        except ValueError:
            cached = None
    if cached and now - cached.get("_fetched_at", 0) < CACHE_TTL:
        return cached, "cache"
    try:
        data = (fetch or _download)()
        if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
            raise ValueError("unexpected feed format")
        data["_fetched_at"] = now
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
        return data, "live"
    except Exception as exc:
        if cached:
            return cached, "stale cache"
        raise FeedUnavailable(f"CISA KEV feed unavailable ({type(exc).__name__})")


def detect_software(texts: list[str]) -> list[dict]:
    """Find software names (and versions if shown) in header evidence like 'Server: Apache/2.4.41'."""
    found = {}
    for t in texts:
        for m in TOKEN_RE.finditer(t or ""):
            name = m.group(1).lower()
            if name not in found or (m.group(2) and not found[name]):
                found[name] = m.group(2) or ""
    return [{"software": k, "version": v} for k, v in sorted(found.items())]


def _name_match(value: str, keywords: list[str]) -> bool:
    """'PHP Group' matches 'php', but 'phpMyAdmin' does not."""
    v = value.lower().strip()
    return any(v == k or v.startswith(k + " ") or v.startswith(k + "(") for k in keywords)


def match(catalog: dict, software: list[dict], limit_per_product: int = 10) -> list[dict]:
    out = []
    for sw in software:
        vendors, products = SOFTWARE_MAP.get(sw["software"], ([], []))
        hits = [v for v in catalog.get("vulnerabilities", [])
                if _name_match(v.get("vendorProject", ""), vendors) and _name_match(v.get("product", ""), products)]
        hits.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
        for v in hits[:limit_per_product]:
            out.append({"software": sw["software"] + (f"/{sw['version']}" if sw["version"] else ""),
                        "cve_id": v.get("cveID", ""), "vendor": v.get("vendorProject", ""),
                        "product": v.get("product", ""), "name": v.get("vulnerabilityName", ""),
                        "date_added": v.get("dateAdded", ""),
                        "ransomware": v.get("knownRansomwareCampaignUse", "Unknown")})
    return out


def feed_status() -> dict:
    """What we know about the cached feed, without downloading anything."""
    path = cache_path()
    if not path.exists():
        return {"cached": False, "status": "not downloaded yet"}
    try:
        data = json.loads(path.read_text())
    except ValueError:
        return {"cached": False, "status": "cache unreadable"}
    age_h = (time.time() - data.get("_fetched_at", 0)) / 3600
    return {"cached": True, "status": "fresh" if age_h < CACHE_TTL / 3600 else "stale (will refresh on next use)",
            "catalog_version": data.get("catalogVersion"), "count": data.get("count") or len(data["vulnerabilities"]),
            "age_hours": round(age_h, 1), "fetched_at_epoch": data.get("_fetched_at")}


def refresh(fetch: Callable[[], dict] | None = None) -> dict:
    """Force a re-download (admin button). Returns feed_status() or raises FeedUnavailable."""
    path = cache_path()
    if path.exists():
        data = json.loads(path.read_text())
        data["_fetched_at"] = 0
        path.write_text(json.dumps(data))
    _, source = load_kev(fetch)
    if source == "stale cache":
        raise FeedUnavailable("CISA KEV feed unavailable - still using the older cached copy")
    return feed_status()
