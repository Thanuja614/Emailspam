"""Email analysis and threat indicator ORM models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base

if TYPE_CHECKING:
    from app.models.ml_model import ModelRegistryRecord
    from app.models.user import User


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class EmailAnalysis(Base):
    """Persisted comprehensive analysis record for a pasted email or uploaded .eml file."""

    __tablename__ = "email_analyses"
    __table_args__ = (
        # Composite indexes accelerate user-scoped timelines and risk-filtered dashboards.
        Index("ix_email_analyses_user_created", "user_id", "created_at"),
        Index("ix_email_analyses_risk_created", "risk_level", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_uuid: Mapped[str] = mapped_column(String(36), unique=True, index=True, nullable=False)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model_version_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("model_registry.id", ondelete="SET NULL"), nullable=True
    )

    # Provenance & Fingerprint
    source_type: Mapped[str] = mapped_column(String(20), nullable=False)  # "pasted_text" | "eml_upload"
    source_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    # Extracted RFC 5322 Header Summary
    sender_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    sender_email: Mapped[str] = mapped_column(String(320), nullable=False, default="")
    sender_domain: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    reply_to_email: Mapped[str] = mapped_column(String(320), nullable=False, default="")
    return_path_email: Mapped[str] = mapped_column(String(320), nullable=False, default="")
    subject: Mapped[str] = mapped_column(String(500), nullable=False, default="(No Subject)")
    auth_spf: Mapped[str] = mapped_column(String(30), nullable=False, default="absent")
    auth_dkim: Mapped[str] = mapped_column(String(30), nullable=False, default="absent")
    auth_dmarc: Mapped[str] = mapped_column(String(30), nullable=False, default="absent")
    received_hops: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    body_excerpt: Mapped[str] = mapped_column(Text, nullable=False, default="")

    # Machine Learning Spam Classifier Outputs
    ml_prediction: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    ml_spam_probability: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    ml_confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    ml_model_name: Mapped[str] = mapped_column(String(80), nullable=False, default="untrained")
    top_spam_tokens_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    # Heuristic & Composite Risk Assessment
    phishing_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    url_risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    sender_risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    attachment_risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    composite_risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_level: Mapped[str] = mapped_column(String(50), nullable=False, index=True)

    # Explicit Separation: Statistical ML Confidence vs Overall Security Certainty
    security_certainty: Mapped[str] = mapped_column(String(40), nullable=False)
    certainty_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    recommendations_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    processing_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, index=True
    )

    owner: Mapped["User"] = relationship("User", back_populates="analyses")
    model_version: Mapped["ModelRegistryRecord | None"] = relationship(
        "ModelRegistryRecord", back_populates="analyses"
    )
    urls: Mapped[list["UrlIndicator"]] = relationship(
        "UrlIndicator",
        back_populates="analysis",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    attachments: Mapped[list["AttachmentIndicator"]] = relationship(
        "AttachmentIndicator",
        back_populates="analysis",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    signals: Mapped[list["ThreatSignal"]] = relationship(
        "ThreatSignal",
        back_populates="analysis",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class UrlIndicator(Base):
    """Static inspection output for each URL extracted from email text or HTML anchors."""

    __tablename__ = "url_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("email_analyses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Stored defanged alongside original sanitized reference so links are never rendered live.
    raw_url: Mapped[str] = mapped_column(Text, nullable=False)
    defanged_url: Mapped[str] = mapped_column(Text, nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    registered_domain: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    scheme: Mapped[str] = mapped_column(String(20), nullable=False, default="http")
    is_ip_literal: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_shortener: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_punycode: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_anchor_mismatch: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    spoof_target_brand: Mapped[str | None] = mapped_column(String(80), nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    reasons_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    analysis: Mapped["EmailAnalysis"] = relationship("EmailAnalysis", back_populates="urls")


class AttachmentIndicator(Base):
    """Metadata-only forensic attributes for email attachments; binaries are never persisted or executed."""

    __tablename__ = "attachment_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("email_analyses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(120), nullable=False, default="application/octet-stream")
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    shannon_entropy: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    has_double_extension: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_executable_risk: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_reason: Mapped[str] = mapped_column(String(500), nullable=False, default="")

    analysis: Mapped["EmailAnalysis"] = relationship("EmailAnalysis", back_populates="attachments")


class ThreatSignal(Base):
    """Individual explainable indicator contributing to phishing, sender, URL, or content risk."""

    __tablename__ = "threat_signals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("email_analyses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    category: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    indicator_name: Mapped[str] = mapped_column(String(120), nullable=False)
    matched_excerpt: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    weight: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)

    analysis: Mapped["EmailAnalysis"] = relationship("EmailAnalysis", back_populates="signals")
