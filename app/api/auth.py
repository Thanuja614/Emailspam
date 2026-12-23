"""Authentication REST API endpoints: register, login, logout, profile, and CSRF tokens."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import (
    AuthContext,
    enforce_auth_rate_limit,
    get_client_ip,
    get_current_auth,
    get_optional_auth,
    get_session_manager,
    verify_api_csrf,
)
from app.config import Settings, get_settings
from app.database import get_db
from app.schemas.auth import (
    AuthResponse,
    CsrfTokenResponse,
    PasswordChangeRequest,
    ProfileUpdateRequest,
    UserLoginRequest,
    UserOut,
    UserRegisterRequest,
)
from app.security.session import SessionManager
from app.services.auth_service import AuthService, record_audit_event


router = APIRouter(prefix="/auth", tags=["Authentication"])


def set_session_cookie(
    response: Response,
    *,
    settings: Settings,
    token: str,
) -> None:
    # HttpOnly prevents JavaScript XSS access; SameSite=Lax mitigates cross-site cookie posts.
    response.set_cookie(
        key=settings.SESSION_COOKIE_NAME,
        value=token,
        max_age=settings.SESSION_MAX_AGE_SECONDS,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )


@router.get("/csrf", response_model=CsrfTokenResponse, summary="Obtain CSRF token bound to session")
def issue_csrf_token(
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> CsrfTokenResponse:
    nonce = ctx.session.nonce if ctx else None
    return CsrfTokenResponse(csrf_token=session_mgr.generate_csrf_token(nonce))


@router.post(
    "/register",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_auth_rate_limit)],
    summary="Register a new user account",
)
def register(
    payload: UserRegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> AuthResponse:
    user = AuthService.register_user(
        db,
        payload,
        ip_address=get_client_ip(request),
    )
    token, nonce = session_mgr.create_session_token(user.id, user.role)
    set_session_cookie(response, settings=settings, token=token)
    csrf_token = session_mgr.generate_csrf_token(nonce)
    return AuthResponse(
        message="Account created and authenticated.",
        user=UserOut.model_validate(user),
        csrf_token=csrf_token,
    )


@router.post(
    "/login",
    response_model=AuthResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
    summary="Authenticate user credentials and establish session cookie",
)
def login(
    payload: UserLoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> AuthResponse:
    user = AuthService.authenticate_user(
        db,
        payload,
        ip_address=get_client_ip(request),
    )
    token, nonce = session_mgr.create_session_token(user.id, user.role)
    set_session_cookie(response, settings=settings, token=token)
    csrf_token = session_mgr.generate_csrf_token(nonce)
    return AuthResponse(
        message="Signed in successfully.",
        user=UserOut.model_validate(user),
        csrf_token=csrf_token,
    )


@router.post(
    "/logout",
    dependencies=[Depends(verify_api_csrf)],
    summary="Terminate authenticated session",
)
def logout(
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, str]:
    record_audit_event(
        db,
        action="LOGOUT",
        actor_username=ctx.user.username,
        user_id=ctx.user.id,
        resource_type="auth",
        resource_id=str(ctx.user.id),
        ip_address=get_client_ip(request),
        status="success",
        details="User logged out.",
    )
    db.commit()
    response.delete_cookie(key=settings.SESSION_COOKIE_NAME, path="/")
    return {"message": "Logged out successfully."}


@router.get("/me", response_model=UserOut, summary="Get authenticated user profile")
def current_profile(ctx: AuthContext = Depends(get_current_auth)) -> UserOut:
    return UserOut.model_validate(ctx.user)


@router.patch(
    "/me",
    response_model=UserOut,
    dependencies=[Depends(verify_api_csrf)],
    summary="Update authenticated user profile metadata",
)
def update_profile(
    payload: ProfileUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> UserOut:
    updated = AuthService.update_profile(
        db,
        ctx.user,
        payload,
        ip_address=get_client_ip(request),
    )
    return UserOut.model_validate(updated)


@router.post(
    "/change-password",
    response_model=AuthResponse,
    dependencies=[Depends(verify_api_csrf), Depends(enforce_auth_rate_limit)],
    summary="Rotate account password and refresh signed session cookie",
)
def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> AuthResponse:
    updated = AuthService.change_password(
        db,
        ctx.user,
        payload,
        ip_address=get_client_ip(request),
    )
    # Issue fresh session nonce & CSRF token after credential rotation.
    token, new_nonce = session_mgr.create_session_token(updated.id, updated.role)
    set_session_cookie(response, settings=settings, token=token)
    new_csrf = session_mgr.generate_csrf_token(new_nonce)
    return AuthResponse(
        message="Password changed and session rotated successfully.",
        user=UserOut.model_validate(updated),
        csrf_token=new_csrf,
    )
