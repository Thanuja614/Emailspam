"""Public and authenticated contact inquiry submission endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.api.deps import (
    AuthContext,
    enforce_auth_rate_limit,
    get_client_ip,
    get_optional_auth,
)
from app.database import get_db
from app.schemas.contact import ContactInquiryCreateRequest, ContactInquiryOut
from app.services.contact_service import ContactService


router = APIRouter(prefix="/contact", tags=["Contact"])


@router.post(
    "",
    response_model=ContactInquiryOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_auth_rate_limit)],
    summary="Submit a contact or false-positive inquiry",
)
def submit_contact_inquiry(
    payload: ContactInquiryCreateRequest,
    request: Request,
    ctx: AuthContext | None = Depends(get_optional_auth),
    db: Session = Depends(get_db),
) -> ContactInquiryOut:
    return ContactService.submit_inquiry(
        db,
        payload,
        user=ctx.user if ctx else None,
        ip_address=get_client_ip(request),
    )
