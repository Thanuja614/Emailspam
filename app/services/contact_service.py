"""Contact inquiry submission and sanitization service."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.models.system import ContactInquiry
from app.models.user import User
from app.schemas.contact import ContactInquiryCreateRequest, ContactInquiryOut
from app.security.sanitizer import sanitize_plain_text
from app.services.auth_service import record_audit_event


class ContactService:
    """Persists sanitized public or authenticated contact submissions."""

    @staticmethod
    def submit_inquiry(
        db: Session,
        payload: ContactInquiryCreateRequest,
        *,
        user: User | None = None,
        ip_address: str = "unknown",
    ) -> ContactInquiryOut:
        inquiry = ContactInquiry(
            user_id=user.id if user else None,
            name=sanitize_plain_text(payload.name, max_length=120),
            email=payload.email,
            subject=sanitize_plain_text(payload.subject, max_length=200),
            category=payload.category,
            message=sanitize_plain_text(payload.message, max_length=4000, collapse_ws=False),
            status="open",
        )
        db.add(inquiry)
        db.flush()

        record_audit_event(
            db,
            action="CONTACT_SUBMITTED",
            actor_username=user.username if user else "guest",
            user_id=user.id if user else None,
            resource_type="contact_inquiry",
            resource_id=str(inquiry.id),
            ip_address=ip_address,
            status="success",
            details=f"Category={payload.category}",
        )
        db.commit()
        db.refresh(inquiry)
        return ContactInquiryOut.model_validate(inquiry)
