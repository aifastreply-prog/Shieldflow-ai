"""Rate limits.

* SlidingWindowLimiter: in-memory limiter (used for failed logins).
* check_scan_allowed: database-based limits for scans, so they survive restarts:
  - each user may run N scans per time window
  - each website has a cool-down between scans (be polite to servers)
"""
from __future__ import annotations

import sqlite3
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone


class RateLimitError(Exception):
    """Raised when an action is attempted too often."""


class SlidingWindowLimiter:
    def __init__(self, max_events: int, window_seconds: float, clock=time.monotonic):
        self.max_events = max_events
        self.window = window_seconds
        self.clock = clock
        self._events: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def _trim(self, key: str, now: float) -> deque:
        q = self._events[key]
        while q and now - q[0] >= self.window:
            q.popleft()
        return q

    def is_blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._trim(key, self.clock())) >= self.max_events

    def hit(self, key: str) -> None:
        with self._lock:
            now = self.clock()
            self._trim(key, now).append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def check_scan_allowed(conn: sqlite3.Connection, user_id: int, website_id: int, *,
                       scans_per_window: int, window_minutes: int,
                       site_cooldown_seconds: int, now: datetime | None = None) -> None:
    """Raise RateLimitError if this scan should not run right now."""
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(minutes=window_minutes)).replace(microsecond=0).isoformat()
    count = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE user_id = ? AND started_at >= ?", (user_id, since)
    ).fetchone()[0]
    if count >= scans_per_window:
        raise RateLimitError(
            f"Scan limit reached: {scans_per_window} scans per {window_minutes} minutes. Please wait."
        )
    row = conn.execute(
        "SELECT started_at FROM scans WHERE website_id = ? ORDER BY started_at DESC LIMIT 1",
        (website_id,),
    ).fetchone()
    if row:
        elapsed = (now - _parse(row["started_at"])).total_seconds()
        if elapsed < site_cooldown_seconds:
            wait = int(site_cooldown_seconds - elapsed) + 1
            raise RateLimitError(f"This website was scanned recently. Try again in {wait} seconds.")
