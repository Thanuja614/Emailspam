"""RBAC-protected Administrative Governance REST API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_admin, verify_api_csrf
from app.database import get_db
from app.models.user import User
from app.schemas.admin import (
    AdminContactUpdateRequest,
    AdminDashboardResponse,
    AdminModelActivateRequest,
    AdminUserUpdateRequest,
    SystemMonitoringOut,
)
from app.schemas.auth import UserOut
from app.schemas.contact import ContactInquiryOut
from app.schemas.ml import ModelComparisonResponse
from app.services.admin_service import AdminService


router = APIRouter(prefix="/admin", tags=["Administration"])


@router.get("/overview", response_model=AdminDashboardResponse, summary="Full admin telemetry & tables")
def admin_overview(
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminDashboardResponse:
    return AdminService.get_admin_dashboard(db)


@router.get("/monitoring", response_model=SystemMonitoringOut, summary="System health & performance snapshot")
def admin_monitoring(
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> SystemMonitoringOut:
    return AdminService.get_monitoring_snapshot(db)


@router.patch(
    "/users/{user_id}",
    response_model=UserOut,
    dependencies=[Depends(verify_api_csrf)],
    summary="Update user role or active status",
)
def admin_update_user(
    user_id: int,
    payload: AdminUserUpdateRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> UserOut:
    return AdminService.update_user(
        db,
        target_user_id=user_id,
        payload=payload,
        acting_admin=admin,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/models/activate",
    response_model=ModelComparisonResponse,
    dependencies=[Depends(verify_api_csrf)],
    summary="Switch active ML spam classifier after SHA-256 verification",
)
def admin_activate_model(
    payload: AdminModelActivateRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ModelComparisonResponse:
    return AdminService.activate_model(
        db,
        algorithm_name=payload.algorithm_name,
        acting_admin=admin,
        ip_address=get_client_ip(request),
    )


@router.patch(
    "/contacts/{inquiry_id}",
    response_model=ContactInquiryOut,
    dependencies=[Depends(verify_api_csrf)],
    summary="Triage a submitted contact inquiry",
)
def admin_triage_contact(
    inquiry_id: int,
    payload: AdminContactUpdateRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ContactInquiryOut:
    return AdminService.update_contact_status(
        db,
        inquiry_id=inquiry_id,
        payload=payload,
        acting_admin=admin,
        ip_address=get_client_ip(request),
    )
