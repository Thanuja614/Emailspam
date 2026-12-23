"""Integration tests for admin safety invariants, last-admin protection, and error handling."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.exceptions import ConflictError, ResourceNotFoundError
from app.schemas.admin import AdminContactUpdateRequest, AdminUserUpdateRequest
from app.schemas.auth import UserRegisterRequest
from app.services.admin_service import AdminService
from app.services.auth_service import AuthService


pytestmark = pytest.mark.integration


def test_admin_self_lockout_and_last_admin_protection(db_session) -> None:
    admin = AuthService.register_user(
        db_session,
        UserRegisterRequest(
            username="root_admin",
            email="root_admin@example.com",
            full_name="Root Admin",
            password="AdminPassword!2026",
        ),
        role="admin",
    )
    analyst = AuthService.register_user(
        db_session,
        UserRegisterRequest(
            username="analyst_two",
            email="analyst2@example.com",
            full_name="Second Analyst",
            password="UserPassword!2026",
        ),
        role="user",
    )

    # Admin cannot suspend or demote themselves
    with pytest.raises(ConflictError):
        AdminService.update_user(
            db_session,
            target_user_id=admin.id,
            payload=AdminUserUpdateRequest(is_active=False),
            acting_admin=admin,
        )
    with pytest.raises(ConflictError):
        AdminService.update_user(
            db_session,
            target_user_id=admin.id,
            payload=AdminUserUpdateRequest(role="user"),
            acting_admin=admin,
        )

    # Promote analyst_two -> admin, then demote back cleanly
    promoted = AdminService.update_user(
        db_session,
        target_user_id=analyst.id,
        payload=AdminUserUpdateRequest(role="admin"),
        acting_admin=admin,
    )
    assert promoted.role == "admin"

    # Now analyst_two can safely be suspended/demoted because root_admin remains active
    demoted = AdminService.update_user(
        db_session,
        target_user_id=analyst.id,
        payload=AdminUserUpdateRequest(role="user", is_active=False),
        acting_admin=admin,
    )
    assert demoted.role == "user"
    assert demoted.is_active is False

    # Missing user or contact raises ResourceNotFoundError
    with pytest.raises(ResourceNotFoundError):
        AdminService.update_user(
            db_session,
            target_user_id=999999,
            payload=AdminUserUpdateRequest(is_active=False),
            acting_admin=admin,
        )
    with pytest.raises(ResourceNotFoundError):
        AdminService.update_contact_status(
            db_session,
            inquiry_id=999999,
            payload=AdminContactUpdateRequest(status="resolved"),
            acting_admin=admin,
        )


def test_validation_error_422_and_empty_eml_400(client: TestClient) -> None:
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "edge_user",
            "email": "edge@example.com",
            "full_name": "Edge Case",
            "password": "EdgePassword!2026",
        },
    )
    csrf = reg.json()["csrf_token"]

    # Too short email text triggers Pydantic 422 structured validation error
    bad_text = client.post(
        "/api/v1/analysis/text",
        headers={"X-CSRF-Token": csrf},
        json={"raw_email": "hi"},
    )
    assert bad_text.status_code == 422
    assert bad_text.json()["error_code"] == "validation_error"

    # Empty .eml upload triggers UploadSecurityError 400
    empty_eml = client.post(
        "/api/v1/analysis/eml",
        headers={"X-CSRF-Token": csrf},
        files={"file": ("empty.eml", b"", "message/rfc822")},
    )
    assert empty_eml.status_code == 400
    assert empty_eml.json()["error_code"] == "unsafe_upload"
