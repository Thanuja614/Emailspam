"""RBAC-protected Administrative Governance REST API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_admin, verify_api_csrf
from app.database import get_db
from app.models.user import User
from app.schemas.admin import (
    AdminContactUpdateRequest,
    AdminDashboardResponse,
    AdminModelActivateRequest,
    AdminUserUpdateRequest,
    DomainPolicyOut,
    DomainPolicyUpsertRequest,
    SystemMonitoringOut,
)
from app.schemas.auth import UserOut
from app.schemas.contact import ContactInquiryOut
from app.schemas.ml import ModelComparisonResponse
from app.services.admin_service import AdminService
from app.services.domain_policy_service import DomainPolicyService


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


@router.get("/domain-policies", response_model=list[DomainPolicyOut], summary="List sender domain policies")
def admin_list_domain_policies(
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[DomainPolicyOut]:
    return [DomainPolicyOut.model_validate(p) for p in DomainPolicyService.list_policies(db)]


@router.post(
    "/domain-policies",
    response_model=DomainPolicyOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(verify_api_csrf)],
    summary="Create or update a sender domain allowlist/blocklist rule",
)
def admin_upsert_domain_policy(
    payload: DomainPolicyUpsertRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DomainPolicyOut:
    rec = DomainPolicyService.upsert_policy(
        db,
        domain=payload.domain,
        policy_type=payload.policy_type,
        notes=payload.notes,
        acting_admin=admin,
        ip_address=get_client_ip(request),
    )
    return DomainPolicyOut.model_validate(rec)


@router.delete(
    "/domain-policies/{policy_id}",
    dependencies=[Depends(verify_api_csrf)],
    summary="Delete a sender domain policy entry",
)
def admin_delete_domain_policy(
    policy_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    DomainPolicyService.delete_policy(
        db,
        policy_id=policy_id,
        acting_admin=admin,
        ip_address=get_client_ip(request),
    )
    return {"message": "Domain policy removed."}
