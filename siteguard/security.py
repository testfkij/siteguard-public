"""Request screening: anti-VPN heuristics, rate limiting and headers."""

from __future__ import annotations

import ipaddress
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

from .config import Config

PROXY_HEADERS = (
    "via",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-real-ip",
    "proxy-connection",
)
SENSITIVE_SEGMENTS = {
    ".env", ".git", ".htaccess", ".htpasswd", "admin.php", "config.json",
    "phpmyadmin", "wp-admin", "wp-json", "xmlrpc.php", "siteguard.sqlite3",
}


@dataclass
class Verdict:
    ok: bool
    reason: str = ""
    status: int = 403


def parse_ip(value: str) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(value.strip())
    except (ValueError, AttributeError):
        return None


def client_ip(request: Any, config: Config) -> str:
    """Only trust forwarding headers when explicitly enabled."""
    if config.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            candidate = parse_ip(forwarded.split(",")[0])
            if candidate is not None:
                return str(candidate)
    if request.client is not None:
        return str(request.client.host)
    return "unknown-peer"


def load_cidrs(config: Config) -> list[ipaddress._BaseNetwork]:
    """Load CIDRs from config and from local list files (one network per line)."""
    from pathlib import Path

    sources: list[str] = list(config.vpn_cidrs)
    for name in config.vpn_cidr_files:
        path = Path(name)
        if not path.is_absolute():
            path = Path.cwd() / path
        if path.is_file():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                entry = line.split("#", 1)[0].strip()
                if entry:
                    sources.append(entry)
    networks: list[ipaddress._BaseNetwork] = []
    for entry in sources:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
    return networks


def classify(
    ip: str,
    headers: Any,
    config: Config,
    networks: list[ipaddress._BaseNetwork],
) -> Verdict:
    """Return a verdict for one client. Heuristics are intentionally conservative."""
    address = parse_ip(ip)

    # Some ASGI test clients and local adapters report a hostname instead of an
    # IP. IP-specific checks cannot apply; rate limiting still covers the peer.
    if address is None:
        return Verdict(True)

    # Local development and tests must keep working out of the box.
    if address.is_loopback:
        return Verdict(True)

    if config.block_private_ips and (
        address.is_private or address.is_link_local or address.is_reserved
    ):
        return Verdict(False, "private or reserved address is not allowed", 403)

    for network in networks:
        if address in network:
            return Verdict(False, "network is blocked (VPN/proxy range)", 403)

    if config.block_proxy_headers and not config.trust_proxy_headers:
        if any(name in headers for name in PROXY_HEADERS):
            return Verdict(False, "proxy forwarding headers are not trusted", 403)

    user_agent = str(headers.get("user-agent", "")).lower()
    for pattern in config.blocked_user_agents:
        if pattern.lower() in user_agent:
            return Verdict(False, "automated scanner detected", 403)

    return Verdict(True)


def suspicious_path(path: str) -> bool:
    lowered = path.lower()
    if "\x00" in path or "\\" in path:
        return True
    if ".." in lowered or "%2e%2e" in lowered or "%2f" in lowered:
        return True
    return any(part in SENSITIVE_SEGMENTS for part in lowered.split("/"))


class RateLimiter:
    """In-process sliding window. Use one shared instance per app process."""

    def __init__(self, limit: int, window: float = 60.0):
        self.limit = max(1, int(limit))
        self.window = window
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, ip: str, now: float | None = None) -> Verdict:
        moment = time.monotonic() if now is None else now
        hits = self._hits.setdefault(ip, deque())
        while hits and moment - hits[0] > self.window:
            hits.popleft()
        if len(hits) >= self.limit:
            return Verdict(False, "rate limit exceeded", 429)
        hits.append(moment)
        return Verdict(True)


def security_headers(config: Config, admin: bool = False) -> dict[str, str]:
    script_source = "'self'" if admin else "'none'"
    policy = (
        "default-src 'self'; base-uri 'none'; object-src 'none'; "
        f"frame-ancestors 'none'; form-action 'self'; script-src {script_source}; "
        "style-src 'self'; img-src 'self' data:; connect-src 'self'; "
        "font-src 'self' data:"
    )
    headers = {
        "Content-Security-Policy": policy,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=(), microphone=(), camera=(), payment=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "X-Permitted-Cross-Domain-Policies": "none",
        "Origin-Agent-Cluster": "?1",
    }
    if config.strict_transport_security:
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if admin:
        headers["Cache-Control"] = "no-store"
    return headers
