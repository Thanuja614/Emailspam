"""REST API endpoints for standalone in-memory static attachment inspection."""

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
from app.analyzers.models import StaticAttachmentTriageOut
from app.analyzers.triage import triage_attachment_bytes
from app.config import Settings, get_settings
from app.database import get_db
from app.exceptions import UploadSecurityError
from app.services.auth_service import record_audit_event


router = APIRouter(prefix="/analyzers", tags=["Attachment Forensics"])


@router.post(
    "/inspect-attachment",
    response_model=StaticAttachmentTriageOut,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(verify_api_csrf), Depends(enforce_analysis_rate_limit)],
    summary="Perform non-executing static triage (magic bytes, ZIP, PDF, Office) on uploaded attachment bytes",
)
async def inspect_attachment(
    request: Request,
    file: UploadFile = File(...),
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> StaticAttachmentTriageOut:
    payload = await file.read(settings.MAX_EML_UPLOAD_BYTES + 1)
    if not payload:
        raise UploadSecurityError("Uploaded file is empty.")
    if len(payload) > settings.MAX_EML_UPLOAD_BYTES:
        raise UploadSecurityError(
            f"Uploaded file exceeds maximum allowed size of {settings.MAX_EML_UPLOAD_BYTES // (1024 * 1024)} MB.",
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
        )

    result = triage_attachment_bytes(file.filename or "attachment.bin", payload)
    record_audit_event(
        db,
        action="ATTACHMENT_STATIC_TRIAGED",
        actor_username=ctx.user.username,
        user_id=ctx.user.id,
        resource_type="attachment_triage",
        resource_id=result.sha256_digest[:16],
        ip_address=get_client_ip(request),
        status="success",
        details=f"Triaged {result.filename} ({result.risk_verdict}, score={result.risk_score}).",
    )
    db.commit()
    return result
