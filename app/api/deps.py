"""FastAPI dependency injection providers for DB sessions, authentication, RBAC, and CSRF."""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.exceptions import AuthenticationError, AuthorizationError, RateLimitExceededError
from app.models.user import User
from app.security.rate_limiter import analysis_rate_limiter, auth_rate_limiter
from app.security.session import SessionManager, SessionPayload


@dataclass(frozen=True)
class AuthContext:
    """Verified user paired with active session payload for CSRF binding."""

    user: User
    session: SessionPayload


def get_session_manager(settings: Settings = Depends(get_settings)) -> SessionManager:
    return SessionManager(settings)


def get_client_ip(request: Request) -> str:
    """Extract peer IP cleanly without trusting arbitrary spoofed headers by default."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def get_optional_auth(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> AuthContext | None:
    """Resolve current user from signed session cookie if present and active."""
    cookie_val = request.cookies.get(settings.SESSION_COOKIE_NAME)
    payload = session_mgr.verify_session_token(cookie_val)
    if payload is None:
        return None
    # Re-query active user state per request so suspended accounts lose access immediately.
    user = db.scalar(select(User).where(User.id == payload.user_id))
    if user is None or not user.is_active:
        return None
    return AuthContext(user=user, session=payload)


def get_current_auth(
    ctx: AuthContext | None = Depends(get_optional_auth),
) -> AuthContext:
    """Require an authenticated active user session."""
    if ctx is None:
        raise AuthenticationError("Authentication required to access this resource.")
    return ctx


def get_current_user(ctx: AuthContext = Depends(get_current_auth)) -> User:
    return ctx.user


def require_admin(user: User = Depends(get_current_user)) -> User:
    """Require administrator role for privileged governance routes."""
    if not user.is_admin:
        raise AuthorizationError("Administrator privileges are required.")
    return user


def verify_api_csrf(
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> None:
    """Enforce valid X-CSRF-Token header bound to the caller's signed session nonce."""
    # Browser cookies are sent automatically on cross-site calls; custom header + HMAC blocks CSRF.
    token = request.headers.get("X-CSRF-Token")
    if not session_mgr.verify_csrf_token(token, session_nonce=ctx.session.nonce):
        raise AuthorizationError("Missing or invalid CSRF security token.")


def enforce_auth_rate_limit(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> None:
    """Throttle login and registration bursts per client IP."""
    auth_rate_limiter.configure(
        settings.AUTH_RATE_LIMIT_MAX_REQUESTS,
        settings.AUTH_RATE_LIMIT_WINDOW_SECONDS,
    )
    allowed, retry_after = auth_rate_limiter.check_and_consume(f"auth:{get_client_ip(request)}")
    if not allowed:
        raise RateLimitExceededError(retry_after_seconds=retry_after)


def enforce_analysis_rate_limit(
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    settings: Settings = Depends(get_settings),
) -> None:
    """Throttle email analysis submissions per authenticated user."""
    analysis_rate_limiter.configure(
        settings.ANALYSIS_RATE_LIMIT_MAX_REQUESTS,
        settings.ANALYSIS_RATE_LIMIT_WINDOW_SECONDS,
    )
    allowed, retry_after = analysis_rate_limiter.check_and_consume(f"scan:{ctx.user.id}")
    if not allowed:
        raise RateLimitExceededError(retry_after_seconds=retry_after)
