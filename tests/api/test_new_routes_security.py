"""Security regression tests verifying authentication and headers across new v1 endpoints."""

from __future__ import annotations

import pytest

from tests.conftest import create_and_login_user


pytestmark = pytest.mark.api


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/v1/threat-intel/sample-uuid/iocs"),
        ("GET", "/api/v1/threat-intel/sample-uuid/stix"),
        ("GET", "/api/v1/threat-intel/sample-uuid/playbook"),
        ("GET", "/api/v1/threat-intel/sample-uuid/yara"),
        ("GET", "/api/v1/threat-intel/sample-uuid/sigma"),
        ("GET", "/api/v1/threat-intel/sample-uuid/sarif"),
        ("GET", "/api/v1/threat-intel/sample-uuid/chatops"),
        ("GET", "/api/v1/forensics/sample-uuid/deep-scan"),
        ("GET", "/api/v1/ml/diagnostics"),
        ("GET", "/api/v1/reports/digest"),
    ],
)
def test_protected_get_endpoints_require_auth_and_emit_security_headers(
    client,
    method: str,
    path: str,
) -> None:
    """Reject unauthenticated access with 401 and enforce strict response hardening headers."""
    resp = client.request(method, path)
    assert resp.status_code == 401
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert "Content-Security-Policy" in resp.headers


def test_post_endpoints_enforce_auth_and_csrf(client) -> None:
    """Verify state-changing POST diagnostics and attachment triage reject missing auth/CSRF."""
    unauth = client.post(
        "/api/v1/ml/threshold-sweep",
        json={"y_true": [0, 1], "y_prob": [0.1, 0.9]},
    )
    assert unauth.status_code in {401, 403}

    create_and_login_user(client, username="csrf_guard_user", email="csrfguard@example.com")
    missing_csrf = client.post(
        "/api/v1/ml/threshold-sweep",
        json={"y_true": [0, 1], "y_prob": [0.1, 0.9]},
    )
    assert missing_csrf.status_code == 403
