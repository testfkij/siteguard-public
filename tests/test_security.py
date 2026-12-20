"""Screening heuristics and rate limiting."""

from siteguard.config import Config
from siteguard.security import RateLimiter, classify, load_cidrs, suspicious_path


def test_cidr_block_and_allow():
    config = Config(vpn_cidrs=["198.51.100.0/24"], vpn_cidr_files=[])
    networks = load_cidrs(config)
    verdict = classify("198.51.100.7", {}, config, networks)
    assert not verdict.ok
    assert verdict.status == 403
    assert classify("203.0.113.7", {}, config, networks).ok


def test_proxy_headers_are_not_trusted_by_default():
    blocked = Config(block_proxy_headers=True, trust_proxy_headers=False)
    assert not classify("8.8.8.8", {"x-forwarded-for": "8.8.8.8"}, blocked, []).ok
    trusted = Config(trust_proxy_headers=True)
    assert classify("8.8.8.8", {"x-forwarded-for": "1.1.1.1"}, trusted, []).ok


def test_scanner_user_agent():
    config = Config()
    verdict = classify("8.8.8.8", {"user-agent": "sqlmap/1.8"}, config, [])
    assert not verdict.ok


def test_non_ip_peer_is_not_hard_rejected(config):
    assert classify("testserver", {}, config, []).ok
    assert classify("unknown-peer", {}, config, []).ok


def test_rate_limiter_sliding_window():
    limiter = RateLimiter(2)
    assert limiter.check("1.2.3.4", now=0).ok
    assert limiter.check("1.2.3.4", now=1).ok
    assert not limiter.check("1.2.3.4", now=2).ok
    assert limiter.check("1.2.3.4", now=70).ok


def test_suspicious_paths():
    assert suspicious_path("/../etc/passwd")
    assert suspicious_path("/%2e%2e/config")
    assert suspicious_path("/.env")
    assert suspicious_path("/wp-json/users")
    assert not suspicious_path("/about.html")
