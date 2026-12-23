"""Email analysis REST API endpoints supporting pasted email text and .eml file uploads."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import (
    AuthContext,
    enforce_analysis_rate_limit,
    get_client_ip,
    get_current_auth,
    verify_api_csrf,
)
from app.config import Settings, get_settings
from app.database import get_db
from app.exceptions import UploadSecurityError
from app.schemas.analysis import EmailAnalysisDetailOut, RawEmailAnalyzeRequest
from app.security.upload_guard import validate_eml_upload
from app.services.analysis_orchestrator import AnalysisOrchestrator
from app.services.report_service import ReportService


router = APIRouter(prefix="/analysis", tags=["Email Analysis"])


@router.post(
    "/text",
    response_model=EmailAnalysisDetailOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(verify_api_csrf), Depends(enforce_analysis_rate_limit)],
    summary="Analyze pasted raw email headers and body content",
)
def analyze_raw_email(
    payload: RawEmailAnalyzeRequest,
    request: Request,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> EmailAnalysisDetailOut:
    if len(payload.raw_email) > settings.MAX_RAW_EMAIL_CHARS:
        raise UploadSecurityError(
            f"Raw email text exceeds maximum length ({settings.MAX_RAW_EMAIL_CHARS} characters).",
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
        )
    orchestrator = AnalysisOrchestrator()
    return orchestrator.analyze_raw_text(
        db,
        user=ctx.user,
        raw_email=payload.raw_email,
        subject_override=payload.subject,
        sender_override=payload.sender,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/eml",
    response_model=EmailAnalysisDetailOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(verify_api_csrf), Depends(enforce_analysis_rate_limit)],
    summary="Analyze an uploaded .eml RFC 5322 email file safely in memory",
)
async def analyze_eml_file(
    request: Request,
    file: UploadFile = File(...),
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> EmailAnalysisDetailOut:
    # Read bounded chunk (+1 byte) to enforce MAX_EML_UPLOAD_BYTES without excessive RAM buffering.
    raw_bytes = await file.read(settings.MAX_EML_UPLOAD_BYTES + 1)
    safe_name = validate_eml_upload(
        filename=file.filename,
        payload=raw_bytes,
        max_bytes=settings.MAX_EML_UPLOAD_BYTES,
    )
    orchestrator = AnalysisOrchestrator()
    return orchestrator.analyze_eml_bytes(
        db,
        user=ctx.user,
        payload=raw_bytes,
        safe_filename=safe_name,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/{analysis_uuid}",
    response_model=EmailAnalysisDetailOut,
    summary="Fetch detailed forensic report for a specific analysis UUID",
)
def get_analysis_by_uuid(
    analysis_uuid: str,
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> EmailAnalysisDetailOut:
    return ReportService.get_analysis_detail(
        db,
        analysis_uuid=analysis_uuid,
        user=ctx.user,
    )
