"""API tests for GET /api/v1/dashboard/hotspots user-scoped threat hotspots."""

from __future__ import annotations

from email.message import EmailMessage

import pytest

from tests.conftest import create_and_login_user


pytestmark = pytest.mark.api


def test_dashboard_hotspots_aggregates_risky_domains_urls_and_isolates_users(client) -> None:
    """Verify risky sender domains, defanged URL hosts, and attachment counts per user."""
    headers = create_and_login_user(client, username="hot_user", email="hotuser@example.com")

    msg = EmailMessage()
    msg["From"] = "security@micros0ft-verify.example"
    msg["To"] = "hotuser@example.com"
    msg["Subject"] = "URGENT verify password immediately"
    msg.set_content("Verify credentials now at http://198.51.100.99/login within 2 hours.")
    msg.add_attachment(
        b"MZ\x90\x00\x03\x00",
        maintype="application",
        subtype="octet-stream",
        filename="auth_patch.exe",
    )

    post_res = client.post(
        "/api/v1/analysis/eml",
        headers=headers,
        files={"file": ("hotspot_trap.eml", msg.as_bytes(), "message/rfc822")},
    )
    assert post_res.status_code == 201

    res = client.get("/api/v1/dashboard/hotspots")
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["risky_attachment_count"] == 1
    assert data["top_sender_domains"][0]["sender_domain"] == "micros0ft-verify.example"
    assert data["top_risky_url_hosts"][0]["defanged_domain"] == "198[.]51[.]100[.]99"

    # Separate user must see empty hotspots
    client.post("/api/v1/auth/logout", headers=headers)
    create_and_login_user(client, username="other_hot", email="otherhot@example.com")
    other = client.get("/api/v1/dashboard/hotspots")
    assert other.status_code == 200
    assert other.json()["top_sender_domains"] == []
    assert other.json()["risky_attachment_count"] == 0
