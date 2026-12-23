"""Integration tests verifying all 12 web UI pages across guest, analyst, and admin users."""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from tests.conftest import create_and_login_user, promote_and_login_admin


pytestmark = pytest.mark.integration


def _extract_csrf(html: str) -> str:
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def test_public_and_protected_web_pages_render_cleanly(client: TestClient, db_session) -> None:
    # 1. Public pages (Landing, Login, Register, About, Contact)
    for path in ("/", "/login", "/register", "/about", "/contact"):
        resp = client.get(path)
        assert resp.status_code == 200, f"Failed GET {path}"
        assert "SentinelMail" in resp.text

    # Protected routes redirect unauthenticated guests to /login.
    for path in ("/dashboard", "/analyze", "/spam-results", "/phishing-analysis", "/history", "/reports", "/admin"):
        resp = client.get(path, follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"].startswith("/login")

    # Submit web contact form cleanly.
    contact_page = client.get("/contact")
    csrf = _extract_csrf(contact_page.text)
    contact_post = client.post(
        "/contact",
        data={
            "name": "Morgan Analyst",
            "email": "morgan@example.com",
            "subject": "Question on SPF validation",
            "category": "general",
            "message": "Does SentinelMail evaluate nested Authentication-Results headers?",
            "csrf_token": csrf,
        },
    )
    assert contact_post.status_code == 201
    assert "logged safely" in contact_post.text

    # Log in as standard analyst and verify analyst pages.
    headers = create_and_login_user(client)
    client.post(
        "/api/v1/analysis/text",
        headers=headers,
        json={"raw_email": "From: alerts@evil.example\nSubject: Verify password now\n\nVerify password at http://198.51.100.2/login"},
    )

    for path in ("/dashboard", "/analyze", "/spam-results", "/phishing-analysis", "/history", "/reports"):
        resp = client.get(path)
        assert resp.status_code == 200, f"Authenticated GET {path} failed"

    # Standard analyst must receive 403 on /admin.
    denied = client.get("/admin")
    assert denied.status_code == 403

    # Log in as admin and verify /admin renders 200.
    client.cookies.clear()
    promote_and_login_admin(client, db_session)
    admin_resp = client.get("/admin")
    assert admin_resp.status_code == 200
    assert "Admin Operations Console" in admin_resp.text
