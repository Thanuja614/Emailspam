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


def test_profile_update_and_password_rotation_flow(client: TestClient) -> None:
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "rotator",
            "email": "rotator@example.com",
            "full_name": "Initial Name",
            "password": "InitialPass!2026",
        },
    )
    csrf = reg.json()["csrf_token"]

    # Update profile full_name cleanly
    upd = client.patch(
        "/api/v1/auth/me",
        headers={"X-CSRF-Token": csrf},
        json={"full_name": "Updated Analyst Name"},
    )
    assert upd.status_code == 200
    assert upd.json()["full_name"] == "Updated Analyst Name"

    # Profile web page renders authenticated
    prof_page = client.get("/profile")
    assert prof_page.status_code == 200
    assert "Updated Analyst Name" in prof_page.text

    # Wrong current password rejected
    bad_pw = client.post(
        "/api/v1/auth/change-password",
        headers={"X-CSRF-Token": csrf},
        json={"current_password": "WrongPassword!1", "new_password": "RotatedPass!2026"},
    )
    assert bad_pw.status_code == 401

    # Password reuse rejected
    reuse_pw = client.post(
        "/api/v1/auth/change-password",
        headers={"X-CSRF-Token": csrf},
        json={"current_password": "InitialPass!2026", "new_password": "InitialPass!2026"},
    )
    assert reuse_pw.status_code == 422

    # Valid rotation succeeds and returns refreshed CSRF token bound to new session nonce
    ok_pw = client.post(
        "/api/v1/auth/change-password",
        headers={"X-CSRF-Token": csrf},
        json={"current_password": "InitialPass!2026", "new_password": "RotatedPass!2026"},
    )
    assert ok_pw.status_code == 200
    new_csrf = ok_pw.json()["csrf_token"]
    assert new_csrf != csrf

    # Old CSRF token bound to old nonce no longer passes; new CSRF token works
    stale_call = client.patch(
        "/api/v1/auth/me",
        headers={"X-CSRF-Token": csrf},
        json={"full_name": "Should Fail"},
    )
    assert stale_call.status_code == 403

    fresh_call = client.patch(
        "/api/v1/auth/me",
        headers={"X-CSRF-Token": new_csrf},
        json={"full_name": "Rotated Session Works"},
    )
    assert fresh_call.status_code == 200

    # Logout and verify old password fails while rotated password logs in cleanly
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": new_csrf})
    old_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "rotator", "password": "InitialPass!2026"},
    )
    assert old_login.status_code == 401

    new_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "rotator", "password": "RotatedPass!2026"},
    )
    assert new_login.status_code == 200
