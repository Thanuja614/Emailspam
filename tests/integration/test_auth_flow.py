"""Integration tests for user registration, login lockout, suspension, and audit logging."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.exceptions import AuthenticationError, ConflictError
from app.models.system import AuditLog
from app.schemas.auth import UserLoginRequest, UserRegisterRequest
from app.services.auth_service import AuthService, MAX_FAILED_LOGIN_ATTEMPTS


pytestmark = pytest.mark.integration


def test_registration_lockout_and_audit_trail(db_session) -> None:
    user = AuthService.register_user(
        db_session,
        UserRegisterRequest(
            username="alice_sec",
            email="alice@example.com",
            full_name="Alice Analyst",
            password="ValidPassword!2026",
        ),
        ip_address="192.0.2.10",
    )
    assert user.id is not None

    with pytest.raises(ConflictError):
        AuthService.register_user(
            db_session,
            UserRegisterRequest(
                username="alice_sec",
                email="other@example.com",
                full_name="Dup",
                password="ValidPassword!2026",
            ),
        )

    # Trigger account lockout after MAX_FAILED_LOGIN_ATTEMPTS incorrect passwords.
    for _ in range(MAX_FAILED_LOGIN_ATTEMPTS):
        with pytest.raises(AuthenticationError):
            AuthService.authenticate_user(
                db_session,
                UserLoginRequest(identifier="alice_sec", password="WrongPassword!"),
                ip_address="192.0.2.10",
            )

    # Even the correct password must be rejected while lockout is active.
    with pytest.raises(AuthenticationError) as lock_exc:
        AuthService.authenticate_user(
            db_session,
            UserLoginRequest(identifier="alice_sec", password="ValidPassword!2026"),
        )
    assert "locked" in lock_exc.value.message.lower()

    actions = [
        log.action
        for log in db_session.scalars(select(AuditLog).order_by(AuditLog.id)).all()
    ]
    assert "USER_REGISTERED" in actions
    assert "ACCOUNT_LOCKED" in actions
    assert "LOGIN_BLOCKED_LOCKED" in actions
