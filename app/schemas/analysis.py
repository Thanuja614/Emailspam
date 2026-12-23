"""Pydantic schemas for email submission and multi-engine threat analysis responses."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class RawEmailAnalyzeRequest(BaseModel):
    """Payload for pasted email text analysis with optional explicit header fields."""

    model_config = ConfigDict(extra="forbid")

    raw_email: str = Field(min_length=10, max_length=200_000)
    subject: str | None = Field(default=None, max_length=500)
    sender: str | None = Field(default=None, max_length=320)

    @field_validator("raw_email")
    @classmethod
    def validate_non_whitespace(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Email content cannot be empty or whitespace only.")
        return value


class UrlIndicatorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int | None = None
    defanged_url: str
    domain: str
    registered_domain: str
    scheme: str
    is_ip_literal: bool
    is_shortener: bool
    is_punycode: bool
    has_anchor_mismatch: bool
    spoof_target_brand: str | None
    risk_score: float
    reasons: list[str] = Field(default_factory=list)


class AttachmentIndicatorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int | None = None
    filename: str
    content_type: str
    size_bytes: int
    sha256_digest: str
    shannon_entropy: float
    has_double_extension: bool
    is_executable_risk: bool
    risk_score: float
    risk_reason: str


class ThreatSignalOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int | None = None
    category: str
    severity: str
    indicator_name: str
    matched_excerpt: str
    weight: float
    explanation: str


class TokenContributionOut(BaseModel):
    token: str
    weight: float
    direction: str


class EmailAnalysisSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    analysis_uuid: str
    source_type: str
    source_filename: str | None
    sender_email: str
    sender_domain: str
    subject: str
    ml_prediction: str
    ml_spam_probability: float
    ml_confidence: float
    phishing_score: float
    composite_risk_score: float
    risk_level: str
    security_certainty: str
    processing_ms: float
    created_at: datetime


class EmailAnalysisDetailOut(EmailAnalysisSummaryOut):
    """Comprehensive forensic report for a single analyzed email."""

    content_sha256: str
    sender_name: str
    reply_to_email: str
    return_path_email: str
    auth_spf: str
    auth_dkim: str
    auth_dmarc: str
    received_hops: int
    body_excerpt: str
    ml_model_name: str
    top_spam_tokens: list[TokenContributionOut] = Field(default_factory=list)
    url_risk_score: float
    sender_risk_score: float
    attachment_risk_score: float
    certainty_note: str
    executive_summary: str
    recommendations: list[str] = Field(default_factory=list)
    urls: list[UrlIndicatorOut] = Field(default_factory=list)
    attachments: list[AttachmentIndicatorOut] = Field(default_factory=list)
    signals: list[ThreatSignalOut] = Field(default_factory=list)


class BatchEmlResultItemOut(BaseModel):
    """Per-file outcome returned from batch .eml scanning."""

    filename: str
    status: str  # "ok" | "error"
    analysis: EmailAnalysisDetailOut | None = None
    error: str | None = None


class BatchEmlAnalyzeResponse(BaseModel):
    """Aggregated summary and item details for multi-file .eml batch analysis."""

    total_submitted: int
    succeeded: int
    failed: int
    high_risk_count: int
    items: list[BatchEmlResultItemOut]


class HeaderForensicsRequest(BaseModel):
    """Raw RFC 5322 header block submitted for SMTP relay hop and auth inspection."""

    model_config = ConfigDict(extra="forbid")

    raw_headers: str = Field(min_length=5, max_length=100_000)


class ReceivedHopOut(BaseModel):
    hop_index: int
    from_host: str
    by_host: str
    with_protocol: str
    ip_addresses: list[str]
    is_private_or_loopback: bool
    timestamp_raw: str
    raw_summary: str


class HeaderForensicsResponse(BaseModel):
    sender_name: str
    sender_email: str
    sender_domain: str
    reply_to_email: str
    return_path_email: str
    subject: str
    message_id: str
    auth_spf: str
    auth_dkim: str
    auth_dmarc: str
    reply_to_mismatch: bool
    return_path_mismatch: bool
    hops: list[ReceivedHopOut]


