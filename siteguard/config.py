"""Configuration loading and safe defaults for SiteGuard."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path


@dataclass
class Config:
    """All values can be overridden in config.json next to the site workspace."""

    host: str = "127.0.0.1"
    port: int = 8000
    site_dir: str = "site"
    data_dir: str = "data"

    # Admin authentication reads the token from this environment variable.
    admin_token_env: str = "SITEGUARD_ADMIN_TOKEN"

    # Proxy handling. Leave trust_proxy_headers off unless a trusted proxy is
    # the only way clients reach the app; otherwise clients can spoof an IP.
    trust_proxy_headers: bool = False
    block_proxy_headers: bool = True
    block_private_ips: bool = False

    rate_limit_per_minute: int = 60

    # Protect the admin API against token guessing.
    admin_max_failures: int = 5
    admin_lockout_minutes: int = 15

    # Enable only when the site is served over HTTPS (e.g. behind a TLS proxy).
    strict_transport_security: bool = False

    # Keep the audit log bounded; 0 disables pruning.
    audit_retention_days: int = 90

    # Anti-VPN: explicit CIDRs plus local CIDR files (one network per line).
    vpn_cidrs: list[str] = field(default_factory=list)
    vpn_cidr_files: list[str] = field(default_factory=lambda: ["data/vpn.txt"])

    blocked_user_agents: list[str] = field(
        default_factory=lambda: ["sqlmap", "nikto", "acunetix", "masscan", "nmap"]
    )

    # Advanced moderation rules. regex patterns must be valid Python regexes.
    blocked_keywords: list[str] = field(
        default_factory=lambda: ["casino", "phishing", "malware", "ransomware"]
    )
    blocked_domains: list[str] = field(
        default_factory=lambda: ["bit.ly", "tinyurl.com", "pastebin.com"]
    )
    blocked_patterns: list[str] = field(default_factory=list)
    moderation_max_chars: int = 20_000

    allowed_extensions: list[str] = field(
        default_factory=lambda: [
            ".html", ".htm", ".css", ".txt", ".ico", ".png", ".jpg",
            ".jpeg", ".gif", ".webp", ".woff", ".woff2", ".json",
        ]
    )

    max_upload_bytes: int = 5_000_000
    max_zip_members: int = 500
    max_compression_ratio: int = 100
    max_total_extracted_bytes: int = 40_000_000
    disallow_hidden_files: bool = True

    # A suspicious request adds one hit. After N hits the IP is auto-blacklisted.
    ban_after_hits: int = 10
    ban_minutes: int = 60

    @classmethod
    def load(cls, path: str | Path) -> "Config":
        source = Path(path)
        data: dict = {}
        if source.exists():
            loaded = json.loads(source.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise ValueError("config.json must contain a JSON object")
            data = loaded
        known = {item.name for item in fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in known})

    def save(self, path: str | Path) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(asdict(self), indent=2) + "\n", encoding="utf-8")

    @property
    def admin_token(self) -> str:
        return os.environ.get(self.admin_token_env, "")

    def paths(self) -> tuple[Path, Path]:
        site = Path(self.site_dir)
        data = Path(self.data_dir)
        if not site.is_absolute():
            site = Path.cwd() / site
        if not data.is_absolute():
            data = Path.cwd() / data
        return site.resolve(), data.resolve()
