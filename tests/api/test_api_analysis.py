"""API tests for pasted email analysis, .eml upload, retrieval, and ownership isolation."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.conftest import create_and_login_user


pytestmark = pytest.mark.api
SAMPLES_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "samples"


def test_analyze_text_eml_and_ownership_isolation(client: TestClient) -> None:
    headers_a = create_and_login_user(client, username="owner_a", email="a@example.com")

    # Pasted phishing text analysis
    res_text = client.post(
        "/api/v1/analysis/text",
        headers=headers_a,
        json={
            "raw_email": (
                'From: "PayPal Billing" <alerts@rogue-domain.example>\n'
                "Subject: URGENT Account Suspended Verify Password\n\n"
                "Verify your password immediately at https://paypa1.com/login"
            )
        },
    )
    assert res_text.status_code == 201
    detail_text = res_text.json()
    assert detail_text["risk_level"] == "High Risk / Potential Phishing"
    assert detail_text["urls"][0]["defanged_url"].startswith("hxxps://")

    # .eml upload analysis
    eml_bytes = (SAMPLES_DIR / "phishing_credential_trap.eml").read_bytes()
    res_eml = client.post(
        "/api/v1/analysis/eml",
        headers=headers_a,
        files={"file": ("phishing_credential_trap.eml", eml_bytes, "message/rfc822")},
    )
    assert res_eml.status_code == 201
    uuid_a = res_eml.json()["analysis_uuid"]
    assert res_eml.json()["attachments"][0]["has_double_extension"] is True

    # Owner A can retrieve own report
    get_a = client.get(f"/api/v1/analysis/{uuid_a}")
    assert get_a.status_code == 200

    # User B must be blocked from reading Owner A's report
    client.cookies.clear()
    create_and_login_user(client, username="other_b", email="b@example.com")
    get_b = client.get(f"/api/v1/analysis/{uuid_a}")
    assert get_b.status_code == 403

    # Missing UUID returns 404
    missing = client.get("/api/v1/analysis/00000000-0000-0000-0000-000000000000")
    assert missing.status_code == 404
