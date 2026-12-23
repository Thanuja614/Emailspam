"""Security hardening regression tests: XSS, SQLi, CSRF, disguised uploads, size limits, headers."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.security.rate_limiter import auth_rate_limiter
from tests.conftest import create_and_login_user


pytestmark = pytest.mark.api


def test_security_headers_present_on_all_responses(client: TestClient) -> None:
    for path in ("/", "/api/v1/health", "/docs"):
        resp = client.get(path)
        assert resp.status_code == 200
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert "Content-Security-Policy" in resp.headers


def test_csrf_xss_sqli_and_upload_hardening(client: TestClient) -> None:
    headers = create_and_login_user(client, username="sec_tester", email="sec@example.com")

    # 1. Missing CSRF header must be blocked on mutating API routes
    no_csrf = client.post(
        "/api/v1/analysis/text",
        json={"raw_email": "Hello world test email content body"},
    )
    assert no_csrf.status_code == 403

    # 2. Stored XSS payload in subject & body must be escaped in HTML templates
    xss_payload = "<script>alert('xss')</script><img src=x onerror=alert(1)>"
    res = client.post(
        "/api/v1/analysis/text",
        headers=headers,
        json={"subject": xss_payload, "raw_email": f"Message {xss_payload} body"},
    )
    assert res.status_code == 201
    uuid_val = res.json()["analysis_uuid"]

    report_html = client.get(f"/reports?analysis_uuid={uuid_val}")
    assert report_html.status_code == 200
    assert "<script>alert('xss')</script>" not in report_html.text
    assert "&lt;script&gt;alert" in report_html.text

    # 3. SQL injection in search query is treated strictly as literal search string
    sqli = client.get("/api/v1/reports", params={"query": "' OR 1=1 --; DROP TABLE users;"})
    assert sqli.status_code == 200
    assert sqli.json()["total"] == 0

    # 4. Disguised binary executable uploaded as .eml must be rejected
    fake_exe = client.post(
        "/api/v1/analysis/eml",
        headers=headers,
        files={"file": ("payload.eml", b"MZ\x90\x00\x03\x00Subject: evil", "message/rfc822")},
    )
    assert fake_exe.status_code == 400

    # 5. Oversized .eml upload returns 413
    oversized = client.post(
        "/api/v1/analysis/eml",
        headers=headers,
        files={"file": ("big.eml", b"Subject: big\n\n" + (b"X" * (5 * 1024 * 1024 + 50)), "message/rfc822")},
    )
    assert oversized.status_code == 413


def test_auth_rate_limiting_returns_429(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.config import get_settings

    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_REQUESTS", "2")
    monkeypatch.setenv("AUTH_RATE_LIMIT_WINDOW_SECONDS", "60")
    get_settings.cache_clear()
    auth_rate_limiter.reset()

    for _ in range(2):
        client.post("/api/v1/auth/login", json={"identifier": "nobody", "password": "bad"})

    throttled = client.post("/api/v1/auth/login", json={"identifier": "nobody", "password": "bad"})
    assert throttled.status_code == 429
    assert "Retry-After" in throttled.headers
