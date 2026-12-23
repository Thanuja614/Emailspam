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


def test_batch_eml_upload_isolates_invalid_files_and_caps_count(client: TestClient) -> None:
    headers = create_and_login_user(client, username="batch_user", email="batch@example.com")
    phish_bytes = (SAMPLES_DIR / "phishing_credential_trap.eml").read_bytes()
    legit_bytes = (SAMPLES_DIR / "legit_newsletter.eml").read_bytes()

    # Mix 2 valid .eml files with 1 disguised executable to confirm partial isolation.
    batch_resp = client.post(
        "/api/v1/analysis/batch",
        headers=headers,
        files=[
            ("files", ("phishing_credential_trap.eml", phish_bytes, "message/rfc822")),
            ("files", ("legit_newsletter.eml", legit_bytes, "message/rfc822")),
            ("files", ("bad.eml", b"MZ\x90\x00not-an-email", "message/rfc822")),
        ],
    )
    assert batch_resp.status_code == 201
    body = batch_resp.json()
    assert body["total_submitted"] == 3
    assert body["succeeded"] == 2
    assert body["failed"] == 1
    assert body["high_risk_count"] >= 1
    assert body["items"][2]["status"] == "error"

    # Submitting more than 10 files in a single batch must be rejected cleanly.
    too_many = [
        ("files", (f"m{i}.eml", legit_bytes, "message/rfc822")) for i in range(11)
    ]
    cap_resp = client.post("/api/v1/analysis/batch", headers=headers, files=too_many)
    assert cap_resp.status_code == 400


def test_header_forensics_endpoint(client: TestClient) -> None:
    headers = create_and_login_user(client, username="hdr_user", email="hdr@example.com")
    resp = client.post(
        "/api/v1/analysis/headers",
        headers=headers,
        json={
            "raw_headers": (
                "From: alerts@bank-portal.example\n"
                "Reply-To: drop@evil.example\n"
                "Authentication-Results: mx.corp.example; spf=fail; dmarc=fail\n"
                "Received: from mx2.evil.example (198.51.100.90) by mx.corp.example with ESMTPS; Wed, 23 Dec 2026 09:00:00 +0000\n"
                "Received: from host.local (10.0.0.5) by mx2.evil.example with SMTP; Wed, 23 Dec 2026 08:59:45 +0000\n"
            )
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["reply_to_mismatch"] is True
    assert body["auth_dmarc"] == "fail"
    assert len(body["hops"]) == 2
    assert body["hops"][0]["is_private_or_loopback"] is True
    assert body["hops"][1]["from_host"] == "mx2.evil.example"

