"""Server-rendered Jinja2 page routes serving all 12 application views."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Form, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.api.auth import set_session_cookie
from app.api.deps import (
    AuthContext,
    enforce_auth_rate_limit,
    get_client_ip,
    get_optional_auth,
    get_session_manager,
)
from app.config import Settings, get_settings
from app.database import get_db
from app.exceptions import ESPDException
from app.schemas.auth import (
    PasswordChangeRequest,
    ProfileUpdateRequest,
    UserLoginRequest,
    UserRegisterRequest,
)
from app.schemas.contact import ContactInquiryCreateRequest
from app.schemas.report import ReportFilterParams
from app.security.session import SessionManager
from app.services.admin_service import AdminService
from app.services.auth_service import AuthService, record_audit_event
from app.services.contact_service import ContactService
from app.services.dashboard_service import DashboardService
from app.services.report_service import ReportService


TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


def _risk_badge_class(risk_level: str) -> str:
    lower = (risk_level or "").lower()
    if "high" in lower:
        return "badge-risk-high"
    if "medium" in lower or "suspicious" in lower:
        return "badge-risk-medium"
    return "badge-risk-safe"


templates.env.filters["risk_badge"] = _risk_badge_class

router = APIRouter(tags=["Web UI"])


def _base_context(
    request: Request,
    *,
    ctx: AuthContext | None,
    session_mgr: SessionManager,
    active_page: str,
    page_title: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble uniform template context with CSRF token, active route, and auth info."""
    nonce = ctx.session.nonce if ctx else None
    csrf_token = session_mgr.generate_csrf_token(nonce)
    context: dict[str, Any] = {
        "request": request,
        "current_user": ctx.user if ctx else None,
        "csrf_token": csrf_token,
        "active_page": active_page,
        "page_title": page_title,
        "error_message": None,
        "success_message": None,
    }
    if extra:
        context.update(extra)
    return context


def _safe_next_path(next_url: str | None) -> str:
    """Reject open-redirect URLs; permit only relative local paths."""
    if not next_url or not next_url.startswith("/") or next_url.startswith("//"):
        return "/dashboard"
    return next_url


def _redirect_login(next_path: str = "/dashboard") -> RedirectResponse:
    return RedirectResponse(
        url=f"/login?next={next_path}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/", response_class=HTMLResponse)
def landing_page(
    request: Request,
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    model_comp = AdminService.get_model_comparison(db)
    context = _base_context(
        request,
        ctx=ctx,
        session_mgr=session_mgr,
        active_page="landing",
        page_title="SentinelMail — Intelligent Email Spam & Phishing Detection",
        extra={"model_comp": model_comp},
    )
    return templates.TemplateResponse(request, "landing.html", context)


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    next: str = Query(default="/dashboard"),
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> Any:
    if ctx is not None:
        return RedirectResponse(url=_safe_next_path(next), status_code=status.HTTP_303_SEE_OTHER)
    context = _base_context(
        request,
        ctx=None,
        session_mgr=session_mgr,
        active_page="login",
        page_title="Sign In — SentinelMail",
        extra={"next_url": _safe_next_path(next)},
    )
    return templates.TemplateResponse(request, "login.html", context)


@router.post("/login", response_class=HTMLResponse, dependencies=[Depends(enforce_auth_rate_limit)])
def login_submit(
    request: Request,
    identifier: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(...),
    next_url: str = Form(default="/dashboard"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> Any:
    if not session_mgr.verify_csrf_token(csrf_token, session_nonce=None):
        context = _base_context(
            request,
            ctx=None,
            session_mgr=session_mgr,
            active_page="login",
            page_title="Sign In — SentinelMail",
            extra={"error_message": "Invalid or expired form security token. Please retry.", "next_url": _safe_next_path(next_url)},
        )
        return templates.TemplateResponse(request, "login.html", context, status_code=403)

    try:
        payload = UserLoginRequest(identifier=identifier, password=password)
        user = AuthService.authenticate_user(db, payload, ip_address=get_client_ip(request))
    except (ValidationError, ESPDException) as exc:
        msg = exc.message if isinstance(exc, ESPDException) else "Please provide valid credentials."
        context = _base_context(
            request,
            ctx=None,
            session_mgr=session_mgr,
            active_page="login",
            page_title="Sign In — SentinelMail",
            extra={"error_message": msg, "next_url": _safe_next_path(next_url), "prefill_identifier": identifier},
        )
        return templates.TemplateResponse(request, "login.html", context, status_code=401)

    token, _ = session_mgr.create_session_token(user.id, user.role)
    response = RedirectResponse(url=_safe_next_path(next_url), status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(response, settings=settings, token=token)
    return response


@router.get("/register", response_class=HTMLResponse)
def register_page(
    request: Request,
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> Any:
    if ctx is not None:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    context = _base_context(
        request,
        ctx=None,
        session_mgr=session_mgr,
        active_page="register",
        page_title="Create Account — SentinelMail",
    )
    return templates.TemplateResponse(request, "register.html", context)


@router.post("/register", response_class=HTMLResponse, dependencies=[Depends(enforce_auth_rate_limit)])
def register_submit(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    full_name: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> Any:
    prefill = {"username": username, "email": email, "full_name": full_name}
    if not session_mgr.verify_csrf_token(csrf_token, session_nonce=None):
        context = _base_context(
            request,
            ctx=None,
            session_mgr=session_mgr,
            active_page="register",
            page_title="Create Account — SentinelMail",
            extra={"error_message": "Invalid or expired security token. Please retry.", "prefill": prefill},
        )
        return templates.TemplateResponse(request, "register.html", context, status_code=403)

    if password != confirm_password:
        context = _base_context(
            request,
            ctx=None,
            session_mgr=session_mgr,
            active_page="register",
            page_title="Create Account — SentinelMail",
            extra={"error_message": "Passwords do not match.", "prefill": prefill},
        )
        return templates.TemplateResponse(request, "register.html", context, status_code=422)

    try:
        payload = UserRegisterRequest(
            username=username,
            email=email,
            full_name=full_name,
            password=password,
        )
        user = AuthService.register_user(db, payload, ip_address=get_client_ip(request))
    except ValidationError as exc:
        err_msg = "; ".join(err.get("msg", "Invalid input") for err in exc.errors())
        context = _base_context(
            request,
            ctx=None,
            session_mgr=session_mgr,
            active_page="register",
            page_title="Create Account — SentinelMail",
            extra={"error_message": err_msg, "prefill": prefill},
        )
        return templates.TemplateResponse(request, "register.html", context, status_code=422)
    except ESPDException as exc:
        context = _base_context(
            request,
            ctx=None,
            session_mgr=session_mgr,
            active_page="register",
            page_title="Create Account — SentinelMail",
            extra={"error_message": exc.message, "prefill": prefill},
        )
        return templates.TemplateResponse(request, "register.html", context, status_code=exc.status_code)

    token, _ = session_mgr.create_session_token(user.id, user.role)
    response = RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(response, settings=settings, token=token)
    return response


@router.post("/logout")
def web_logout(
    request: Request,
    csrf_token: str = Form(...),
    ctx: AuthContext | None = Depends(get_optional_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> RedirectResponse:
    if ctx and session_mgr.verify_csrf_token(csrf_token, session_nonce=ctx.session.nonce):
        record_audit_event(
            db,
            action="LOGOUT",
            actor_username=ctx.user.username,
            user_id=ctx.user.id,
            resource_type="auth",
            resource_id=str(ctx.user.id),
            ip_address=get_client_ip(request),
            status="success",
            details="User logged out via web UI.",
        )
        db.commit()
    response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(key=settings.SESSION_COOKIE_NAME, path="/")
    return response


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(
    request: Request,
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
    db: Session = Depends(get_db),
) -> Any:
    if ctx is None:
        return _redirect_login("/dashboard")
    summary = DashboardService.get_summary(db, user_id=ctx.user.id)
    context = _base_context(
        request,
        ctx=ctx,
        session_mgr=session_mgr,
        active_page="dashboard",
        page_title="Security Dashboard — SentinelMail",
        extra={"summary": summary},
    )
    return templates.TemplateResponse(request, "dashboard.html", context)


@router.get("/analyze", response_class=HTMLResponse)
def analyze_page(
    request: Request,
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
    settings: Settings = Depends(get_settings),
) -> Any:
    if ctx is None:
        return _redirect_login("/analyze")
    context = _base_context(
        request,
        ctx=ctx,
        session_mgr=session_mgr,
        active_page="analyze",
        page_title="Analyze Email — SentinelMail",
        extra={"max_upload_mb": settings.MAX_EML_UPLOAD_BYTES // (1024 * 1024)},
    )
    return templates.TemplateResponse(request, "analyze.html", context)


@router.get("/spam-results", response_class=HTMLResponse)
def spam_results_page(
    request: Request,
    analysis_uuid: str | None = Query(default=None),
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
    db: Session = Depends(get_db),
) -> Any:
    if ctx is None:
        return _redirect_login("/spam-results")
    analysis = (
        ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
        if analysis_uuid
        else ReportService.get_latest_for_user(db, user=ctx.user)
    )
    model_comp = AdminService.get_model_comparison(db)
    context = _base_context(
        request,
        ctx=ctx,
        session_mgr=session_mgr,
        active_page="spam_results",
        page_title="Spam Detection & ML Metrics — SentinelMail",
        extra={"analysis": analysis, "model_comp": model_comp},
    )
    return templates.TemplateResponse(request, "spam_results.html", context)


@router.get("/phishing-analysis", response_class=HTMLResponse)
def phishing_analysis_page(
    request: Request,
    analysis_uuid: str | None = Query(default=None),
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
    db: Session = Depends(get_db),
) -> Any:
    if ctx is None:
        return _redirect_login("/phishing-analysis")
    analysis = (
        ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
        if analysis_uuid
        else ReportService.get_latest_for_user(db, user=ctx.user)
    )
    context = _base_context(
        request,
        ctx=ctx,
        session_mgr=session_mgr,
        active_page="phishing_analysis",
        page_title="Phishing & URL Threat Inspection — SentinelMail",
        extra={"analysis": analysis},
    )
    return templates.TemplateResponse(request, "phishing_analysis.html", context)


@router.get("/history", response_class=HTMLResponse)
def history_page(
    request: Request,
    page: int = Query(default=1, ge=1),
    risk_level: str | None = Query(default=None),
    ml_prediction: str | None = Query(default=None),
    source_type: str | None = Query(default=None),
    query: str | None = Query(default=None),
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
    db: Session = Depends(get_db),
) -> Any:
    if ctx is None:
        return _redirect_login("/history")
    filters = ReportFilterParams(
        page=page,
        page_size=12,
        risk_level=risk_level or None,
        ml_prediction=ml_prediction or None,
        source_type=source_type or None,
        query=query or None,
    )
    history = ReportService.list_history(db, user=ctx.user, filters=filters)
    context = _base_context(
        request,
        ctx=ctx,
        session_mgr=session_mgr,
        active_page="history",
        page_title="Analysis History — SentinelMail",
        extra={"history": history, "filters": filters},
    )
    return templates.TemplateResponse(request, "history.html", context)


@router.get("/reports", response_class=HTMLResponse)
def reports_page(
    request: Request,
    analysis_uuid: str | None = Query(default=None),
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
    db: Session = Depends(get_db),
) -> Any:
    if ctx is None:
        return _redirect_login("/reports")
    analysis = (
        ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
        if analysis_uuid
        else ReportService.get_latest_for_user(db, user=ctx.user)
    )
    recent_list = ReportService.list_history(
        db,
        user=ctx.user,
        filters=ReportFilterParams(page=1, page_size=10),
    )
    context = _base_context(
        request,
        ctx=ctx,
        session_mgr=session_mgr,
        active_page="reports",
        page_title="Forensic Analysis Reports — SentinelMail",
        extra={"analysis": analysis, "recent_list": recent_list},
    )
    return templates.TemplateResponse(request, "reports.html", context)


@router.get("/admin", response_class=HTMLResponse)
def admin_dashboard_page(
    request: Request,
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
    db: Session = Depends(get_db),
) -> Any:
    if ctx is None:
        return _redirect_login("/admin")
    if not ctx.user.is_admin:
        context = _base_context(
            request,
            ctx=ctx,
            session_mgr=session_mgr,
            active_page="dashboard",
            page_title="Access Denied — SentinelMail",
            extra={"error_message": "Administrator role is required to open the Admin Operations Console."},
        )
        return templates.TemplateResponse(request, "about.html", context, status_code=403)
    admin_data = AdminService.get_admin_dashboard(db)
    context = _base_context(
        request,
        ctx=ctx,
        session_mgr=session_mgr,
        active_page="admin",
        page_title="Admin Operations Console — SentinelMail",
        extra={"admin_data": admin_data},
    )
    return templates.TemplateResponse(request, "admin.html", context)


@router.get("/about", response_class=HTMLResponse)
def about_page(
    request: Request,
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    model_comp = AdminService.get_model_comparison(db)
    context = _base_context(
        request,
        ctx=ctx,
        session_mgr=session_mgr,
        active_page="about",
        page_title="About & Methodology — SentinelMail",
        extra={"model_comp": model_comp},
    )
    return templates.TemplateResponse(request, "about.html", context)


@router.get("/contact", response_class=HTMLResponse)
def contact_page(
    request: Request,
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> HTMLResponse:
    context = _base_context(
        request,
        ctx=ctx,
        session_mgr=session_mgr,
        active_page="contact",
        page_title="Contact Security Team — SentinelMail",
    )
    return templates.TemplateResponse(request, "contact.html", context)


@router.post("/contact", response_class=HTMLResponse, dependencies=[Depends(enforce_auth_rate_limit)])
def contact_submit(
    request: Request,
    name: str = Form(...),
    email: str = Form(...),
    subject: str = Form(...),
    category: str = Form(default="general"),
    message: str = Form(...),
    csrf_token: str = Form(...),
    ctx: AuthContext | None = Depends(get_optional_auth),
    db: Session = Depends(get_db),
    session_mgr: SessionManager = Depends(get_session_manager),
) -> HTMLResponse:
    nonce = ctx.session.nonce if ctx else None
    if not session_mgr.verify_csrf_token(csrf_token, session_nonce=nonce):
        context = _base_context(
            request,
            ctx=ctx,
            session_mgr=session_mgr,
            active_page="contact",
            page_title="Contact Security Team — SentinelMail",
            extra={"error_message": "Invalid or expired form security token. Please reload and retry."},
        )
        return templates.TemplateResponse(request, "contact.html", context, status_code=403)

    try:
        payload = ContactInquiryCreateRequest(
            name=name,
            email=email,
            subject=subject,
            category=category,  # type: ignore[arg-type]
            message=message,
        )
        ContactService.submit_inquiry(
            db,
            payload,
            user=ctx.user if ctx else None,
            ip_address=get_client_ip(request),
        )
    except ValidationError as exc:
        err_msg = "; ".join(err.get("msg", "Invalid field") for err in exc.errors())
        context = _base_context(
            request,
            ctx=ctx,
            session_mgr=session_mgr,
            active_page="contact",
            page_title="Contact Security Team — SentinelMail",
            extra={"error_message": err_msg},
        )
        return templates.TemplateResponse(request, "contact.html", context, status_code=422)

    context = _base_context(
        request,
        ctx=ctx,
        session_mgr=session_mgr,
        active_page="contact",
        page_title="Contact Security Team — SentinelMail",
        extra={"success_message": "Your inquiry has been logged safely for security team review."},
    )
    return templates.TemplateResponse(request, "contact.html", context, status_code=201)


@router.get("/profile", response_class=HTMLResponse)
def profile_page(
    request: Request,
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
    db: Session = Depends(get_db),
) -> Any:
    if ctx is None:
        return _redirect_login("/profile")
    audit_logs = AuthService.get_user_audit_logs(db, ctx.user.id)
    context = _base_context(
        request,
        ctx=ctx,
        session_mgr=session_mgr,
        active_page="profile",
        page_title="Account Profile & Security — SentinelMail",
        extra={"audit_logs": audit_logs},
    )
    return templates.TemplateResponse(request, "profile.html", context)


@router.post("/profile/update", response_class=HTMLResponse)
def profile_update_submit(
    request: Request,
    full_name: str = Form(...),
    csrf_token: str = Form(...),
    ctx: AuthContext | None = Depends(get_optional_auth),
    session_mgr: SessionManager = Depends(get_session_manager),
    db: Session = Depends(get_db),
) -> Any:
    if ctx is None:
        return _redirect_login("/profile")
    if not session_mgr.verify_csrf_token(csrf_token, session_nonce=ctx.session.nonce):
        audit_logs = AuthService.get_user_audit_logs(db, ctx.user.id)
        return templates.TemplateResponse(
            request,
            "profile.html",
            _base_context(
                request,
                ctx=ctx,
                session_mgr=session_mgr,
                active_page="profile",
                page_title="Account Profile & Security — SentinelMail",
                extra={"audit_logs": audit_logs, "error_message": "Invalid or expired CSRF token."},
            ),
            status_code=403,
        )

    try:
        updated_user = AuthService.update_profile(
            db,
            ctx.user,
            ProfileUpdateRequest(full_name=full_name),
            ip_address=get_client_ip(request),
        )
        refreshed_ctx = AuthContext(user=updated_user, session=ctx.session)
        audit_logs = AuthService.get_user_audit_logs(db, updated_user.id)
        return templates.TemplateResponse(
            request,
            "profile.html",
            _base_context(
                request,
                ctx=refreshed_ctx,
                session_mgr=session_mgr,
                active_page="profile",
                page_title="Account Profile & Security — SentinelMail",
                extra={"audit_logs": audit_logs, "success_message": "Profile details updated."},
            ),
        )
    except ValidationError as exc:
        audit_logs = AuthService.get_user_audit_logs(db, ctx.user.id)
        err_msg = "; ".join(err.get("msg", "Invalid field") for err in exc.errors())
        return templates.TemplateResponse(
            request,
            "profile.html",
            _base_context(
                request,
                ctx=ctx,
                session_mgr=session_mgr,
                active_page="profile",
                page_title="Account Profile & Security — SentinelMail",
                extra={"audit_logs": audit_logs, "error_message": err_msg},
            ),
            status_code=422,
        )


@router.post("/profile/password", response_class=HTMLResponse, dependencies=[Depends(enforce_auth_rate_limit)])
def profile_password_submit(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    confirm_new_password: str = Form(...),
    csrf_token: str = Form(...),
    ctx: AuthContext | None = Depends(get_optional_auth),
    settings: Settings = Depends(get_settings),
    session_mgr: SessionManager = Depends(get_session_manager),
    db: Session = Depends(get_db),
) -> Any:
    if ctx is None:
        return _redirect_login("/profile")
    audit_logs = AuthService.get_user_audit_logs(db, ctx.user.id)

    if not session_mgr.verify_csrf_token(csrf_token, session_nonce=ctx.session.nonce):
        return templates.TemplateResponse(
            request,
            "profile.html",
            _base_context(
                request,
                ctx=ctx,
                session_mgr=session_mgr,
                active_page="profile",
                page_title="Account Profile & Security — SentinelMail",
                extra={"audit_logs": audit_logs, "error_message": "Invalid or expired CSRF token."},
            ),
            status_code=403,
        )

    if new_password != confirm_new_password:
        return templates.TemplateResponse(
            request,
            "profile.html",
            _base_context(
                request,
                ctx=ctx,
                session_mgr=session_mgr,
                active_page="profile",
                page_title="Account Profile & Security — SentinelMail",
                extra={"audit_logs": audit_logs, "error_message": "New passwords do not match."},
            ),
            status_code=422,
        )

    try:
        updated_user = AuthService.change_password(
            db,
            ctx.user,
            PasswordChangeRequest(current_password=current_password, new_password=new_password),
            ip_address=get_client_ip(request),
        )
    except (ValidationError, ESPDException) as exc:
        msg = exc.message if isinstance(exc, ESPDException) else "Password does not meet security policy."
        code = exc.status_code if isinstance(exc, ESPDException) else 422
        audit_logs = AuthService.get_user_audit_logs(db, ctx.user.id)
        return templates.TemplateResponse(
            request,
            "profile.html",
            _base_context(
                request,
                ctx=ctx,
                session_mgr=session_mgr,
                active_page="profile",
                page_title="Account Profile & Security — SentinelMail",
                extra={"audit_logs": audit_logs, "error_message": msg},
            ),
            status_code=code,
        )

    new_token, new_nonce = session_mgr.create_session_token(updated_user.id, updated_user.role)
    from app.security.session import SessionPayload
    rotated_ctx = AuthContext(
        user=updated_user,
        session=SessionPayload(user_id=updated_user.id, role=updated_user.role, nonce=new_nonce),
    )
    audit_logs = AuthService.get_user_audit_logs(db, updated_user.id)
    response = templates.TemplateResponse(
        request,
        "profile.html",
        _base_context(
            request,
            ctx=rotated_ctx,
            session_mgr=session_mgr,
            active_page="profile",
            page_title="Account Profile & Security — SentinelMail",
            extra={"audit_logs": audit_logs, "success_message": "Password changed and session rotated."},
        ),
    )
    set_session_cookie(response, settings=settings, token=new_token)
    return response
