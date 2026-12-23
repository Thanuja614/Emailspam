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
from app.exceptions import ESPDException, UploadSecurityError
from app.schemas.analysis import (
    BatchEmlAnalyzeResponse,
    BatchEmlResultItemOut,
    EmailAnalysisDetailOut,
    HeaderForensicsRequest,
    HeaderForensicsResponse,
    RawEmailAnalyzeRequest,
    ReceivedHopOut,
)
from app.security.sanitizer import sanitize_filename
from app.security.upload_guard import validate_eml_upload
from app.services.analysis_orchestrator import AnalysisOrchestrator
from app.services.email_parser import EmailParserService
from app.services.report_service import ReportService
from app.services.risk_scorer import RISK_HIGH


MAX_BATCH_EML_FILES = 10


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


@router.post(
    "/batch",
    response_model=BatchEmlAnalyzeResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(verify_api_csrf), Depends(enforce_analysis_rate_limit)],
    summary="Analyze up to 10 uploaded .eml files in a single static scan batch",
)
async def analyze_eml_batch(
    request: Request,
    files: list[UploadFile] = File(...),
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> BatchEmlAnalyzeResponse:
    if not files:
        raise UploadSecurityError("At least one .eml file must be provided.")
    if len(files) > MAX_BATCH_EML_FILES:
        raise UploadSecurityError(
            f"Batch upload is capped at {MAX_BATCH_EML_FILES} .eml files per request."
        )

    orchestrator = AnalysisOrchestrator()
    client_ip = get_client_ip(request)
    items: list[BatchEmlResultItemOut] = []
    succeeded = 0
    failed = 0
    high_risk_count = 0

    for upload in files:
        display_name = sanitize_filename(upload.filename, fallback="unknown.eml")
        try:
            raw_bytes = await upload.read(settings.MAX_EML_UPLOAD_BYTES + 1)
            safe_name = validate_eml_upload(
                filename=upload.filename,
                payload=raw_bytes,
                max_bytes=settings.MAX_EML_UPLOAD_BYTES,
            )
            detail = orchestrator.analyze_eml_bytes(
                db,
                user=ctx.user,
                payload=raw_bytes,
                safe_filename=safe_name,
                ip_address=client_ip,
            )
            succeeded += 1
            if detail.risk_level == RISK_HIGH:
                high_risk_count += 1
            items.append(
                BatchEmlResultItemOut(filename=safe_name, status="ok", analysis=detail)
            )
        except ESPDException as exc:
            # Isolate per-file validation failures so valid files in the batch still complete.
            failed += 1
            items.append(
                BatchEmlResultItemOut(filename=display_name, status="error", error=exc.message)
            )

    return BatchEmlAnalyzeResponse(
        total_submitted=len(files),
        succeeded=succeeded,
        failed=failed,
        high_risk_count=high_risk_count,
        items=items,
    )


@router.post(
    "/headers",
    response_model=HeaderForensicsResponse,
    dependencies=[Depends(verify_api_csrf), Depends(enforce_analysis_rate_limit)],
    summary="Inspect raw RFC 5322 headers for SMTP relay hops, alignment, and auth outcomes",
)
def inspect_email_headers(
    payload: HeaderForensicsRequest,
    _ctx: AuthContext = Depends(get_current_auth),
    settings: Settings = Depends(get_settings),
) -> HeaderForensicsResponse:
    parser = EmailParserService(max_mime_parts=settings.MAX_MIME_PARTS)
    res = parser.inspect_headers_only(payload.raw_headers)
    return HeaderForensicsResponse(
        sender_name=res.sender_name,
        sender_email=res.sender_email,
        sender_domain=res.sender_domain,
        reply_to_email=res.reply_to_email,
        return_path_email=res.return_path_email,
        subject=res.subject,
        message_id=res.message_id,
        auth_spf=res.auth_spf,
        auth_dkim=res.auth_dkim,
        auth_dmarc=res.auth_dmarc,
        reply_to_mismatch=res.reply_to_mismatch,
        return_path_mismatch=res.return_path_mismatch,
        hops=[
            ReceivedHopOut(
                hop_index=h.hop_index,
                from_host=h.from_host,
                by_host=h.by_host,
                with_protocol=h.with_protocol,
                ip_addresses=h.ip_addresses,
                is_private_or_loopback=h.is_private_or_loopback,
                timestamp_raw=h.timestamp_raw,
                raw_summary=h.raw_summary,
            )
            for h in res.hops
        ],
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
