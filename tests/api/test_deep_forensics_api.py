"""API integration tests for GET /api/v1/forensics/{analysis_uuid}/deep-scan."""

from __future__ import annotations

import pytest

from tests.conftest import create_and_login_user


pytestmark = pytest.mark.api


def test_deep_forensics_endpoint_detects_homoglyph_and_enforces_ownership(client) -> None:
    """Verify deep forensics catches punycode spoofs, Reply-To divergence, and 403 RBAC."""
    headers = create_and_login_user(client, username="forensics_owner", email="fowner@example.com")
    puny_host = "payp\u0430l".encode("idna").decode("ascii") + ".example"

    scan = client.post(
        "/api/v1/analysis/text",
        headers=headers,
        json={
            "raw_email": (
                "From: alerts@micros0ft-verify.example\n"
                "Reply-To: attacker-collector@evil.example\n"
                "Authentication-Results: mx.example.org; spf=fail; dmarc=fail\n"
                "Subject: Urgent verification\n\n"
                f"Verify credentials at https://{puny_host}/login immediately."
            )
        },
    )
    assert scan.status_code == 201
    analysis_uuid = scan.json()["analysis_uuid"]

    res = client.get(f"/api/v1/forensics/{analysis_uuid}/deep-scan")
    assert res.status_code == 200, res.text
    payload = res.json()
    assert payload["analysis_uuid"] == analysis_uuid
    assert payload["overall_forensic_flags"] >= 2
    brands = {h["matched_brand"] for h in payload["homoglyph_findings"]}
    assert {"paypal", "microsoft"}.issubset(brands)
    notes_joined = " ".join(payload["risk_notes"])
    assert "Authentication verification failures" in notes_joined
    assert "Reply-To address" in notes_joined

    # Different user cannot inspect deep forensics for another user's analysis
    client.post("/api/v1/auth/logout", headers=headers)
    create_and_login_user(client, username="forensics_other", email="fother@example.com")
    assert client.get(f"/api/v1/forensics/{analysis_uuid}/deep-scan").status_code == 403
