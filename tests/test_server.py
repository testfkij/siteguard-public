"""End-to-end checks through the FastAPI test client."""

import pytest
from fastapi.testclient import TestClient

from siteguard.server import create_app


@pytest.fixture
def client(config, monkeypatch):
    monkeypatch.setenv("SITEGUARD_TEST_TOKEN", "test-token")
    site, _ = config.paths()
    site.mkdir(parents=True, exist_ok=True)
    (site / "index.html").write_text(
        "<h1>Hi</h1><script>evil()</script><p onclick=\"x()\">text</p>",
        encoding="utf-8",
    )
    with TestClient(create_app(config)) as test_client:
        yield test_client


ADMIN = {"X-SiteGuard-Token": "test-token"}


def test_health_and_security_headers(client):
    response = client.get("/_siteguard/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert "nosniff" in response.headers["x-content-type-options"]
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_served_page_is_sanitised(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "<script" not in response.text
    assert "onclick" not in response.text
    assert "<h1>Hi</h1>" in response.text
    assert "script-src 'none'" in response.headers["content-security-policy"]


def test_admin_requires_token(client):
    assert client.get("/_siteguard/api/stats").status_code == 401
    assert client.get("/_siteguard/api/stats", headers=ADMIN).status_code == 200


def test_ban_and_unban(client):
    added = client.post(
        "/_siteguard/api/blacklist",
        headers=ADMIN,
        json={"ip": "198.51.100.44", "reason": "test"},
    )
    assert added.status_code == 200
    assert any(item["ip"] == "198.51.100.44" for item in client.get(
        "/_siteguard/api/blacklist", headers=ADMIN
    ).json())
    removed = client.delete("/_siteguard/api/blacklist/198.51.100.44", headers=ADMIN)
    assert removed.json()["removed"] is True


def test_moderation_queue_and_decision(client):
    review = client.post(
        "/_siteguard/api/moderation", headers=ADMIN, json={"text": "cheap casino now"}
    ).json()
    assert review["verdict"] == "block"
    assert review["queued_id"] is not None
    decision = client.post(
        f"/_siteguard/api/moderation/{review['queued_id']}/decide",
        headers=ADMIN,
        json={"decision": "reject"},
    )
    assert decision.status_code == 200


def test_missing_page_and_suspicious_path(client):
    assert client.get("/missing.html").status_code == 404
    assert client.get("/../config.json").status_code in (400, 403, 404)


def test_admin_ui_has_no_inline_script(client):
    page = client.get("/_siteguard/admin").text
    assert 'src="/_siteguard/admin.js"' in page
    assert "<script>" not in page
    assert 'id="doctor"' in page


def test_doctor_endpoint_and_no_store(client):
    response = client.get("/_siteguard/api/doctor", headers=ADMIN)
    assert response.status_code == 200
    assert isinstance(response.json(), list)
    assert response.headers["cache-control"] == "no-store"


def test_admin_token_brute_force_lockout(config, monkeypatch):
    monkeypatch.setenv("SITEGUARD_TEST_TOKEN", "correct-token")
    with TestClient(create_app(config)) as test_client:
        for _ in range(config.admin_max_failures - 1):
            result = test_client.get(
                "/_siteguard/api/stats", headers={"X-SiteGuard-Token": "wrong"}
            )
            assert result.status_code == 401
        locked = test_client.get(
            "/_siteguard/api/stats", headers={"X-SiteGuard-Token": "wrong"}
        )
        assert locked.status_code == 429
        blocked = test_client.get(
            "/_siteguard/api/stats", headers={"X-SiteGuard-Token": "correct-token"}
        )
        assert blocked.status_code == 429
