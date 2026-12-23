"""User account ORM model with role-based access control and brute-force lockout state."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base

if TYPE_CHECKING:
    from app.models.analysis import EmailAnalysis
    from app.models.system import AuditLog, ContactInquiry


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp for consistent SQLite/PostgreSQL persistence."""
    return datetime.now(timezone.utc)


class User(Base):
    """Application user account supporting standard analysts and security administrators."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    # Stored strictly as an Argon2id hash; never expose this attribute in API DTOs.
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="user", index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    analyses: Mapped[list["EmailAnalysis"]] = relationship(
        "EmailAnalysis",
        back_populates="owner",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    audit_logs: Mapped[list["AuditLog"]] = relationship("AuditLog", back_populates="user")
    contact_inquiries: Mapped[list["ContactInquiry"]] = relationship(
        "ContactInquiry", back_populates="user"
    )

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"
