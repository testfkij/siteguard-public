"""Configuration validation, admin lockout and data pruning."""

from siteguard.config import Config
from siteguard.db import Store
from siteguard.hardening import (
    AdminGuard,
    prune_audit,
    prune_expired_bans,
    validate_config,
)


def test_validate_config_reports_invalid_settings():
    config = Config(
        port=0,
        rate_limit_per_minute=0,
        vpn_cidrs=["not-a-cidr"],
        allowed_extensions=["html"],
        blocked_patterns=["[unclosed"],
    )
    issues = validate_config(config)
    assert any("port" in item for item in issues)
    assert any("rate_limit_per_minute" in item for item in issues)
    assert any("vpn_cidrs" in item for item in issues)
    assert any("allowed_extensions" in item for item in issues)
    assert any("blocked_patterns" in item for item in issues)


def test_validate_config_accepts_defaults(config):
    assert validate_config(config) == []


def test_admin_guard_lockout_and_reset():
    guard = AdminGuard(3, 5)
    assert not guard.record_failure("1.2.3.4", now=0)
    assert not guard.record_failure("1.2.3.4", now=1)
    assert guard.record_failure("1.2.3.4", now=2)
    assert guard.is_locked("1.2.3.4", now=3)
    assert guard.seconds_remaining("1.2.3.4", now=3) > 0
    guard.clear("1.2.3.4")
    assert not guard.is_locked("1.2.3.4", now=3)


def test_prune_audit_and_expired_bans(tmp_path):
    store = Store(tmp_path / "guard.sqlite3")
    store.audit("1.2.3.4", "old", "x")
    with store.connect() as conn:
        conn.execute("UPDATE audit SET ts = ?", (0,))
    store.audit("1.2.3.4", "new", "y")
    assert prune_audit(store, 90) == 1
    assert len(store.list_audit()) == 1

    store.ban("1.2.3.4", "expired", 1)
    with store.connect() as conn:
        conn.execute("UPDATE blacklist SET expires_at = ?", (1,))
    assert prune_expired_bans(store) == 1
    assert store.list_bans() == []
