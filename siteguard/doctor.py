"""Pre-flight checks for a SiteGuard installation."""

from __future__ import annotations

import sys

from . import __version__
from .config import Config
from .db import Store
from .hardening import validate_config
from .security import load_cidrs


def run_doctor(config: Config) -> list[dict]:
    """Return structured check results: status is ok, warn or fail."""
    results: list[dict] = []

    def add(status: str, check: str, detail: str) -> None:
        results.append({"status": status, "check": check, "detail": detail})

    if sys.version_info >= (3, 11):
        add("ok", "python", f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    else:
        add("fail", "python", "Python 3.11 or newer is required")

    add("ok", "version", f"siteguard {__version__}")

    for problem in validate_config(config):
        add("fail", "config", problem)
    if not validate_config(config):
        add("ok", "config", "settings are valid")

    token = config.admin_token
    if not token:
        add("warn", "admin token", "SITEGUARD_ADMIN_TOKEN is unset; admin API is disabled")
    elif len(token) < 16:
        add("warn", "admin token", "token is shorter than 16 characters; use a longer random secret")
    else:
        add("ok", "admin token", "set from the environment")

    if config.host in ("0.0.0.0", "::", ""):
        add("warn", "bind address", "listening on all interfaces; put TLS and a reverse proxy in front")
    else:
        add("ok", "bind address", config.host)

    if config.strict_transport_security:
        add("warn", "HSTS", "enabled; serve over HTTPS only or browsers will refuse plain HTTP")

    networks = load_cidrs(config)
    if networks:
        add("ok", "anti-VPN ranges", f"{len(networks)} CIDR network(s) loaded")
    else:
        add("warn", "anti-VPN ranges", "no CIDRs loaded; run `python -m siteguard update-vpn-list`")

    site_dir, data_dir = config.paths()
    if site_dir.is_dir():
        add("ok", "site directory", str(site_dir))
    else:
        add("warn", "site directory", f"missing: {site_dir}; run `python -m siteguard init`")
    if (site_dir / "index.html").is_file():
        add("ok", "index.html", "present")
    else:
        add("warn", "index.html", "no homepage yet; run `python -m siteguard init`")

    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        probe = data_dir / ".siteguard-write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        add("ok", "data directory", f"writable: {data_dir}")
        counts = Store(data_dir / "siteguard.sqlite3").counts()
        add("ok", "database", f"{counts['bans']} ban(s), {counts['pending_moderation']} pending review(s)")
    except OSError as exc:
        add("fail", "data directory", f"not writable: {exc}")

    if ".html" not in {str(item).lower() for item in config.allowed_extensions}:
        add("warn", "allowed extensions", ".html is not in allowed_extensions")
    else:
        add("ok", "allowed extensions", f"{len(config.allowed_extensions)} type(s)")

    return results


def format_report(results: list[dict]) -> str:
    labels = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL"}
    lines = [f"[{labels.get(item['status'], 'INFO')}] {item['check']}: {item['detail']}" for item in results]
    failures = sum(1 for item in results if item["status"] == "fail")
    warnings = sum(1 for item in results if item["status"] == "warn")
    lines.append(f"summary: {failures} error(s), {warnings} warning(s)")
    return "\n".join(lines)
