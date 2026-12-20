"""Shared fixtures for the SiteGuard test suite."""

import pytest

from siteguard.config import Config


@pytest.fixture
def config(tmp_path):
    return Config(
        site_dir=str(tmp_path / "site"),
        data_dir=str(tmp_path / "data"),
        vpn_cidrs=[],
        vpn_cidr_files=[],
        rate_limit_per_minute=1000,
        blocked_keywords=["casino"],
        blocked_domains=["bit.ly"],
        admin_token_env="SITEGUARD_TEST_TOKEN",
    )
