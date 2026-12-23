"""Dashboard telemetry REST API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_current_auth
from app.database import get_db
from app.schemas.dashboard import DashboardSummaryResponse
from app.services.dashboard_service import DashboardService


router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary", response_model=DashboardSummaryResponse, summary="Get user dashboard KPIs and chart data")
def dashboard_summary(
    days: int = Query(default=14, ge=7, le=90),
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> DashboardSummaryResponse:
    return DashboardService.get_summary(db, user_id=ctx.user.id, trend_days=days)
