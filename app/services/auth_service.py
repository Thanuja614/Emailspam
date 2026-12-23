"""Authentication service handling user registration, Argon2id verification, lockout, and audit logging."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.exceptions import AuthenticationError, ConflictError, ESPDException
from app.models.system import AuditLog
from app.models.user import User
from app.schemas.auth import (
    PasswordChangeRequest,
    ProfileUpdateRequest,
    UserLoginRequest,
    UserRegisterRequest,
)
from app.security.password import (
    hash_password,
    needs_rehash,
    validate_password_strength,
    verify_dummy_password,
    verify_password,
)


MAX_FAILED_LOGIN_ATTEMPTS = 5
LOCKOUT_DURATION_MINUTES = 15


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_aware(dt: datetime | None) -> datetime | None:
    """Normalize SQLite naive datetimes into timezone-aware UTC for safe comparison."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def record_audit_event(
    db: Session,
    *,
    action: str,
    actor_username: str = "anonymous",
    user_id: int | None = None,
    resource_type: str = "auth",
    resource_id: str = "",
    ip_address: str = "unknown",
    status: str = "success",
    details: str = "",
) -> None:
    """Persist an auditable security or administrative event without breaking main flow."""
    entry = AuditLog(
        user_id=user_id,
        actor_username=actor_username[:80],
        action=action[:80],
        resource_type=resource_type[:60],
        resource_id=str(resource_id)[:80],
        ip_address=ip_address[:64],
        status=status[:20],
        details=details[:1000],
    )
    db.add(entry)


class AuthService:
    """Encapsulates user account lifecycle, lockout protections, and audit logging."""

    @staticmethod
    def register_user(
        db: Session,
        payload: UserRegisterRequest,
        *,
        role: str = "user",
        ip_address: str = "unknown",
    ) -> User:
        """Create a new user account after validating password policy and uniqueness."""
        # Enforce password strength prior to checking existence or creating database rows.
        pw_errors = validate_password_strength(payload.password)
        if pw_errors:
            raise ESPDException(" ".join(pw_errors), status_code=422, error_code="weak_password")

        # Normalize lookups and enforce uniqueness across both username and email columns.
        existing = db.scalar(
            select(User).where(
                or_(User.username == payload.username, User.email == payload.email)
            )
        )
        if existing is not None:
            if existing.username == payload.username:
                raise ConflictError("This username is already taken.")
            raise ConflictError("An account with this email address already exists.")

        user = User(
            username=payload.username,
            email=payload.email,
            full_name=payload.full_name,
            password_hash=hash_password(payload.password),
            role=role,
            is_active=True,
        )
        db.add(user)
        # Flush generates user.id immediately so AuditLog references the new primary key.
        db.flush()

        record_audit_event(
            db,
            action="USER_REGISTERED",
            actor_username=user.username,
            user_id=user.id,
            resource_type="user",
            resource_id=str(user.id),
            ip_address=ip_address,
            status="success",
            details=f"Registered account with role={user.role}.",
        )
        db.commit()
        db.refresh(user)
        return user

    @staticmethod
    def authenticate_user(
        db: Session,
        payload: UserLoginRequest,
        *,
        ip_address: str = "unknown",
    ) -> User:
        """Verify user credentials with brute-force lockout and timing-safe unknown-user defense."""
        identifier = payload.identifier.strip().lower()
        user = db.scalar(
            select(User).where(or_(User.username == identifier, User.email == identifier))
        )

        if user is None:
            # Execute dummy Argon2 verification to equalize timing against valid usernames.
            verify_dummy_password(payload.password)
            record_audit_event(
                db,
                action="LOGIN_FAILED",
                actor_username=identifier[:80],
                ip_address=ip_address,
                status="failure",
                details="Invalid credentials submitted.",
            )
            db.commit()
            raise AuthenticationError("Invalid username/email or password.")

        if not user.is_active:
            record_audit_event(
                db,
                action="LOGIN_BLOCKED_INACTIVE",
                actor_username=user.username,
                user_id=user.id,
                resource_type="user",
                resource_id=str(user.id),
                ip_address=ip_address,
                status="failure",
                details="Suspended account login attempted.",
            )
            db.commit()
            raise AuthenticationError("Your account has been suspended. Contact an administrator.")

        now = _utc_now()
        locked_until = _ensure_aware(user.locked_until)
        if locked_until is not None and locked_until > now:
            record_audit_event(
                db,
                action="LOGIN_BLOCKED_LOCKED",
                actor_username=user.username,
                user_id=user.id,
                resource_type="user",
                resource_id=str(user.id),
                ip_address=ip_address,
                status="failure",
                details="Attempted login while temporary lockout active.",
            )
            db.commit()
            raise AuthenticationError(
                "Account temporarily locked due to repeated failed attempts. Please try again later."
            )

        if not verify_password(user.password_hash, payload.password):
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= MAX_FAILED_LOGIN_ATTEMPTS:
                user.locked_until = now + timedelta(minutes=LOCKOUT_DURATION_MINUTES)
                action = "ACCOUNT_LOCKED"
                detail = f"Account locked for {LOCKOUT_DURATION_MINUTES} minutes after failed attempts."
            else:
                action = "LOGIN_FAILED"
                detail = f"Failed attempt {user.failed_login_attempts}/{MAX_FAILED_LOGIN_ATTEMPTS}."

            record_audit_event(
                db,
                action=action,
                actor_username=user.username,
                user_id=user.id,
                resource_type="user",
                resource_id=str(user.id),
                ip_address=ip_address,
                status="failure",
                details=detail,
            )
            db.commit()
            raise AuthenticationError("Invalid username/email or password.")

        # Successful authentication resets lockout counters and upgrades hash params if needed.
        if needs_rehash(user.password_hash):
            user.password_hash = hash_password(payload.password)
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login_at = now

        record_audit_event(
            db,
            action="LOGIN_SUCCESS",
            actor_username=user.username,
            user_id=user.id,
            resource_type="user",
            resource_id=str(user.id),
            ip_address=ip_address,
            status="success",
            details="User authenticated successfully.",
        )
        db.commit()
        db.refresh(user)
        return user

    @staticmethod
    def update_profile(
        db: Session,
        user: User,
        payload: ProfileUpdateRequest,
        *,
        ip_address: str = "unknown",
    ) -> User:
        """Update authenticated user's full display name and record an audit event."""
        user.full_name = payload.full_name
        record_audit_event(
            db,
            action="PROFILE_UPDATED",
            actor_username=user.username,
            user_id=user.id,
            resource_type="user",
            resource_id=str(user.id),
            ip_address=ip_address,
            status="success",
            details="Updated account profile full_name.",
        )
        db.commit()
        db.refresh(user)
        return user

    @staticmethod
    def change_password(
        db: Session,
        user: User,
        payload: PasswordChangeRequest,
        *,
        ip_address: str = "unknown",
    ) -> User:
        """Verify current password, enforce password policy, prevent reuse, and rotate hash."""
        if not verify_password(user.password_hash, payload.current_password):
            record_audit_event(
                db,
                action="PASSWORD_CHANGE_FAILED",
                actor_username=user.username,
                user_id=user.id,
                resource_type="auth",
                resource_id=str(user.id),
                ip_address=ip_address,
                status="failure",
                details="Current password verification failed.",
            )
            db.commit()
            raise AuthenticationError("Current password is incorrect.")

        if payload.current_password == payload.new_password:
            raise ESPDException(
                "New password must differ from your current password.",
                status_code=422,
                error_code="password_reuse",
            )

        pw_errors = validate_password_strength(payload.new_password)
        if pw_errors:
            raise ESPDException(" ".join(pw_errors), status_code=422, error_code="weak_password")

        user.password_hash = hash_password(payload.new_password)
        record_audit_event(
            db,
            action="PASSWORD_CHANGED",
            actor_username=user.username,
            user_id=user.id,
            resource_type="auth",
            resource_id=str(user.id),
            ip_address=ip_address,
            status="success",
            details="User rotated account password and session nonce.",
        )
        db.commit()
        db.refresh(user)
        return user

    @staticmethod
    def get_user_audit_logs(db: Session, user_id: int, limit: int = 15) -> list[AuditLog]:
        """Fetch recent security audit events scoped to the given user."""
        return list(
            db.scalars(
                select(AuditLog)
                .where(AuditLog.user_id == user_id)
                .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
                .limit(limit)
            ).all()
        )
