"""Deep static email forensics API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_client_ip, get_current_auth
from app.database import get_db
from app.forensics.models import DeepForensicsReport
from app.forensics.service import build_deep_forensics_report
from app.services.auth_service import record_audit_event
from app.services.report_service import ReportService


router = APIRouter(prefix="/forensics", tags=["Deep Forensics"])


@router.get(
    "/{analysis_uuid}/deep-scan",
    response_model=DeepForensicsReport,
    summary="Run IDN homoglyph, confusable skeleton, RLO, and smuggling forensics on an analyzed email",
)
def run_deep_forensics_scan(
    analysis_uuid: str,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> DeepForensicsReport:
    detail = ReportService.get_analysis_detail(db, analysis_uuid=analysis_uuid, user=ctx.user)
    report = build_deep_forensics_report(detail)
    record_audit_event(
        db,
        action="DEEP_FORENSICS_VIEWED",
        actor_username=ctx.user.username,
        user_id=ctx.user.id,
        resource_type="forensics",
        resource_id=analysis_uuid,
        ip_address=get_client_ip(request),
        status="success",
        details=f"Completed deep forensics scan ({report.overall_forensic_flags} flags).",
    )
    db.commit()
    return report
