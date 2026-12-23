"""Pydantic schemas for analysis history pagination and reporting filters."""

from __future__ import annotations

from pydantic import BaseModel, Field

from app.schemas.analysis import EmailAnalysisSummaryOut


class ReportFilterParams(BaseModel):
    page: int = Field(default=1, ge=1, le=10_000)
    page_size: int = Field(default=15, ge=1, le=100)
    risk_level: str | None = None
    ml_prediction: str | None = None
    source_type: str | None = None
    query: str | None = Field(default=None, max_length=120)


class PaginatedHistoryResponse(BaseModel):
    items: list[EmailAnalysisSummaryOut]
    total: int
    page: int
    page_size: int
    total_pages: int


class SenderDomainSummaryOut(BaseModel):
    """Per-domain frequency and mean risk score within an analyst's digest window."""

    sender_domain: str
    email_count: int
    avg_risk_score: float


class ReportDigestResponse(BaseModel):
    """Structured threat digest aggregating user-scoped risk, ML, domain, and category statistics."""

    days: int
    total_analyzed: int
    average_risk_score: float
    risk_breakdown: dict[str, int] = Field(default_factory=dict)
    ml_breakdown: dict[str, int] = Field(default_factory=dict)
    top_sender_domains: list[SenderDomainSummaryOut] = Field(default_factory=list)
    top_threat_categories: dict[str, int] = Field(default_factory=dict)
