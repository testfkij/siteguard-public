"""Hardening helpers: config validation, admin lockout and local data pruning."""

from __future__ import annotations

import ipaddress
import re
import time
from collections import defaultdict, deque

from .config import Config
from .db import Store


def validate_config(config: Config) -> list[str]:
    """Return a list of configuration errors; an empty list means valid."""
    issues: list[str] = []

    if not (1 <= int(config.port) <= 65535):
        issues.append("port must be between 1 and 65535")

    numeric_limits = (
        ("rate_limit_per_minute", config.rate_limit_per_minute, 1),
        ("admin_max_failures", config.admin_max_failures, 1),
        ("admin_lockout_minutes", config.admin_lockout_minutes, 1),
        ("audit_retention_days", config.audit_retention_days, 0),
        ("moderation_max_chars", config.moderation_max_chars, 1),
        ("max_upload_bytes", config.max_upload_bytes, 1),
        ("max_zip_members", config.max_zip_members, 1),
        ("max_compression_ratio", config.max_compression_ratio, 1),
        ("max_total_extracted_bytes", config.max_total_extracted_bytes, 1),
        ("ban_after_hits", config.ban_after_hits, 1),
        ("ban_minutes", config.ban_minutes, 1),
    )
    for name, value, minimum in numeric_limits:
        try:
            if int(value) < minimum:
                issues.append(f"{name} must be >= {minimum}")
        except (TypeError, ValueError):
            issues.append(f"{name} must be a number")

    for entry in config.vpn_cidrs:
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError:
            issues.append(f"invalid CIDR in vpn_cidrs: {entry}")

    for extension in config.allowed_extensions:
        if not str(extension).startswith(".") or len(str(extension)) < 2:
            issues.append(f"allowed_extensions entries must start with '.': {extension}")

    for pattern in config.blocked_patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            issues.append(f"invalid blocked_patterns regex {pattern!r}: {exc}")

    return issues


class AdminGuard:
    """Sliding-window lockout for repeated wrong admin tokens."""

    def __init__(self, max_failures: int = 5, lockout_minutes: int = 15):
        self.max_failures = max(1, int(max_failures))
        self.window = max(1, int(lockout_minutes)) * 60.0
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, ip: str, moment: float) -> deque[float]:
        hits = self._failures.setdefault(ip, deque())
        while hits and moment - hits[0] > self.window:
            hits.popleft()
        return hits

    def record_failure(self, ip: str, now: float | None = None) -> bool:
        """Record a failed attempt and return True when the peer is now locked out."""
        moment = time.monotonic() if now is None else now
        hits = self._prune(ip, moment)
        hits.append(moment)
        return len(hits) >= self.max_failures

    def is_locked(self, ip: str, now: float | None = None) -> bool:
        moment = time.monotonic() if now is None else now
        hits = self._prune(ip, moment)
        return len(hits) >= self.max_failures

    def seconds_remaining(self, ip: str, now: float | None = None) -> int:
        moment = time.monotonic() if now is None else now
        hits = self._prune(ip, moment)
        if len(hits) < self.max_failures:
            return 0
        return max(1, int(self.window - (moment - hits[0])))

    def clear(self, ip: str) -> None:
        self._failures.pop(ip, None)


def prune_audit(store: Store, days: int) -> int:
    """Delete audit rows older than ``days``. Returns the number of rows removed."""
    if days <= 0:
        return 0
    cutoff = time.time() - days * 86_400
    with store.connect() as conn:
        cursor = conn.execute("DELETE FROM audit WHERE ts < ?", (cutoff,))
        return int(cursor.rowcount)


def prune_expired_bans(store: Store) -> int:
    """Remove blacklist rows whose expiry has passed."""
    with store.connect() as conn:
        cursor = conn.execute(
            "DELETE FROM blacklist WHERE expires_at IS NOT NULL AND expires_at < ?",
            (time.time(),),
        )
        return int(cursor.rowcount)
