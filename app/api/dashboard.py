"""Dashboard telemetry REST API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_current_auth
from app.database import get_db
from app.models.analysis import AttachmentIndicator, EmailAnalysis, UrlIndicator
from app.schemas.dashboard import DashboardSummaryResponse
from app.services.dashboard_service import DashboardService


router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


class DomainHotspotOut(BaseModel):
    sender_domain: str
    email_count: int
    max_risk_score: float


class UrlHotspotOut(BaseModel):
    defanged_domain: str
    occurrences: int
    max_url_risk: float


class DashboardHotspotsResponse(BaseModel):
    """User-scoped top risky sender domains, embedded link hosts, and attachment counts."""

    top_sender_domains: list[DomainHotspotOut] = Field(default_factory=list)
    top_risky_url_hosts: list[UrlHotspotOut] = Field(default_factory=list)
    risky_attachment_count: int = 0


@router.get("/summary", response_model=DashboardSummaryResponse, summary="Get user dashboard KPIs and chart data")
def dashboard_summary(
    days: int = Query(default=14, ge=7, le=90),
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> DashboardSummaryResponse:
    return DashboardService.get_summary(db, user_id=ctx.user.id, trend_days=days)


@router.get("/hotspots", response_model=DashboardHotspotsResponse, summary="Get top risky domains and URL hosts")
def dashboard_hotspots(
    limit: int = Query(default=10, ge=1, le=50),
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> DashboardHotspotsResponse:
    """Aggregate high-risk sender domains, URL hosts, and attachment warnings for the active user."""
    domain_rows = db.execute(
        select(
            EmailAnalysis.sender_domain,
            func.count(EmailAnalysis.id),
            func.max(EmailAnalysis.composite_risk_score),
        )
        .where(
            EmailAnalysis.user_id == ctx.user.id,
            EmailAnalysis.sender_domain != "",
            EmailAnalysis.composite_risk_score >= 30.0,
        )
        .group_by(EmailAnalysis.sender_domain)
        .order_by(func.max(EmailAnalysis.composite_risk_score).desc(), func.count(EmailAnalysis.id).desc())
        .limit(limit)
    ).all()

    url_rows = db.execute(
        select(
            UrlIndicator.domain,
            func.count(UrlIndicator.id),
            func.max(UrlIndicator.risk_score),
        )
        .join(EmailAnalysis, UrlIndicator.analysis_id == EmailAnalysis.id)
        .where(
            EmailAnalysis.user_id == ctx.user.id,
            UrlIndicator.domain != "",
            UrlIndicator.risk_score >= 30.0,
        )
        .group_by(UrlIndicator.domain)
        .order_by(func.max(UrlIndicator.risk_score).desc(), func.count(UrlIndicator.id).desc())
        .limit(limit)
    ).all()

    att_count = int(
        db.scalar(
            select(func.count(AttachmentIndicator.id))
            .join(EmailAnalysis, AttachmentIndicator.analysis_id == EmailAnalysis.id)
            .where(
                EmailAnalysis.user_id == ctx.user.id,
                AttachmentIndicator.risk_score >= 40.0,
            )
        )
        or 0
    )

    return DashboardHotspotsResponse(
        top_sender_domains=[
            DomainHotspotOut(
                sender_domain=str(dom),
                email_count=int(cnt),
                max_risk_score=round(float(mx or 0.0), 1),
            )
            for dom, cnt, mx in domain_rows
        ],
        top_risky_url_hosts=[
            UrlHotspotOut(
                defanged_domain=str(host).replace(".", "[.]"),
                occurrences=int(cnt),
                max_url_risk=round(float(mx or 0.0), 1),
            )
            for host, cnt, mx in url_rows
        ],
        risky_attachment_count=att_count,
    )
