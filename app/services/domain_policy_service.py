"""Sender domain allowlist and blocklist policy service."""

from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.exceptions import ESPDException, ResourceNotFoundError
from app.models.system import DomainPolicy
from app.models.user import User
from app.security.sanitizer import sanitize_plain_text
from app.services.auth_service import record_audit_event


_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def normalize_policy_domain(raw_domain: str) -> str:
    cleaned = raw_domain.strip().lower().lstrip("@")
    if not _DOMAIN_RE.match(cleaned) or len(cleaned) > 253:
        raise ESPDException(
            "Invalid domain format. Provide a valid hostname such as partner.example.org.",
            status_code=422,
            error_code="invalid_domain",
        )
    return cleaned


class DomainPolicyService:
    """Manages sender domain policies and evaluates incoming email sender domains."""

    @staticmethod
    def list_policies(db: Session) -> list[DomainPolicy]:
        return list(
            db.scalars(select(DomainPolicy).order_by(DomainPolicy.policy_type, DomainPolicy.domain)).all()
        )

    @staticmethod
    def upsert_policy(
        db: Session,
        *,
        domain: str,
        policy_type: str,
        notes: str,
        acting_admin: User,
        ip_address: str = "unknown",
    ) -> DomainPolicy:
        norm_domain = normalize_policy_domain(domain)
        clean_notes = sanitize_plain_text(notes, max_length=300)
        existing = db.scalar(select(DomainPolicy).where(DomainPolicy.domain == norm_domain))

        if existing is not None:
            existing.policy_type = policy_type
            existing.notes = clean_notes
            existing.created_by = acting_admin.username
            record = existing
        else:
            record = DomainPolicy(
                domain=norm_domain,
                policy_type=policy_type,
                notes=clean_notes,
                created_by=acting_admin.username,
            )
            db.add(record)
            db.flush()

        record_audit_event(
            db,
            action="DOMAIN_POLICY_UPSERTED",
            actor_username=acting_admin.username,
            user_id=acting_admin.id,
            resource_type="domain_policy",
            resource_id=norm_domain,
            ip_address=ip_address,
            status="success",
            details=f"Set {norm_domain} -> {policy_type}",
        )
        db.commit()
        db.refresh(record)
        return record

    @staticmethod
    def delete_policy(
        db: Session,
        *,
        policy_id: int,
        acting_admin: User,
        ip_address: str = "unknown",
    ) -> None:
        record = db.scalar(select(DomainPolicy).where(DomainPolicy.id == policy_id))
        if record is None:
            raise ResourceNotFoundError("Domain policy record not found.")
        domain_name = record.domain
        db.delete(record)
        record_audit_event(
            db,
            action="DOMAIN_POLICY_DELETED",
            actor_username=acting_admin.username,
            user_id=acting_admin.id,
            resource_type="domain_policy",
            resource_id=domain_name,
            ip_address=ip_address,
            status="success",
            details=f"Deleted domain policy for {domain_name}",
        )
        db.commit()

    @staticmethod
    def lookup_sender_policy(db: Session, sender_domain: str) -> DomainPolicy | None:
        """Look up exact sender domain or parent domain matches in domain_policies."""
        if not sender_domain:
            return None
        parts = sender_domain.strip().lower().split(".")
        # Check exact host first, then walk parent domain levels (e.g. mail.corp.org -> corp.org).
        candidates = [".".join(parts[i:]) for i in range(len(parts) - 1)]
        if not candidates:
            return None
        matches = list(
            db.scalars(select(DomainPolicy).where(DomainPolicy.domain.in_(candidates))).all()
        )
        if not matches:
            return None
        by_domain = {m.domain: m for m in matches}
        for cand in candidates:
            if cand in by_domain:
                return by_domain[cand]
        return None
