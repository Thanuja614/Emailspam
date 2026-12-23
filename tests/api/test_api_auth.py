"""API tests for authentication endpoints: register, login, profile, csrf, and logout."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


pytestmark = pytest.mark.api


def test_auth_api_full_lifecycle(client: TestClient) -> None:
    # Register new user
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "api_user",
            "email": "api_user@example.com",
            "full_name": "API User",
            "password": "StrongApiPass!2026",
        },
    )
    assert reg.status_code == 201
    data = reg.json()
    assert data["user"]["username"] == "api_user"
    assert "password_hash" not in data["user"]
    csrf = data["csrf_token"]

    # Profile accessible via signed session cookie
    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == "api_user@example.com"

    # Logout without CSRF fails with 403
    bad_logout = client.post("/api/v1/auth/logout")
    assert bad_logout.status_code == 403

    # Logout with valid CSRF clears cookie
    good_logout = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert good_logout.status_code == 200

    # Profile after logout returns 401
    after_me = client.get("/api/v1/auth/me")
    assert after_me.status_code == 401

    # Re-login using email identifier
    login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "api_user@example.com", "password": "StrongApiPass!2026"},
    )
    assert login.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 200
