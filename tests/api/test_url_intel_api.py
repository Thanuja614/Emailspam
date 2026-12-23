"""API tests for POST /api/v1/threat-intel/inspect-url standalone static URL forensic endpoint."""

from __future__ import annotations

import base64

import pytest

from tests.conftest import create_and_login_user


pytestmark = pytest.mark.api


def test_url_inspect_endpoint_unpacks_redirects_dword_ips_and_typosquats(client) -> None:
    """Verify CSRF enforcement, Base64 redirect unpacking, DWORD IPs, and Damerau typosquats."""
    headers = create_and_login_user(client, username="url_hunter", email="urlhunter@example.com")

    no_csrf = client.post(
        "/api/v1/threat-intel/inspect-url",
        json={"url": "https://example.org/docs"},
    )
    assert no_csrf.status_code == 403

    target = "https://mcirosoft.com/login"
    b64 = base64.urlsafe_b64encode(target.encode("utf-8")).decode("ascii").rstrip("=")
    tricky = f"https://tracker.example/go?next={b64}"

    resp = client.post(
        "/api/v1/threat-intel/inspect-url",
        headers=headers,
        json={"url": tricky},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["redirects"]["used_base64_parameter"] is True
    assert data["redirects"]["redirect_hops"] == 1
    assert data["typosquat"]["matched_brand_domain"] == "microsoft.com"
    assert data["typosquat"]["is_typosquat_suspect"] is True
    assert data["static_url_risk"] >= 75.0

    dword_resp = client.post(
        "/api/v1/threat-intel/inspect-url",
        headers=headers,
        json={"url": "http://3325256705/verify"},
    )
    assert dword_resp.status_code == 200
    assert dword_resp.json()["obfuscated_uri"]["resolved_dotted_ipv4"] == "198.51.100.1"
    assert dword_resp.json()["static_url_risk"] >= 85.0
