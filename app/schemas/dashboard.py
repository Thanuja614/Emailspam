"""Pydantic schemas for main dashboard KPIs, distributions, and Chart.js time series."""

from __future__ import annotations

from pydantic import BaseModel

from app.schemas.analysis import EmailAnalysisSummaryOut


class DashboardKpisOut(BaseModel):
    total_analyzed: int
    spam_detected: int
    phishing_high_risk: int
    legitimate_emails: int
    suspicious_medium_risk: int
    avg_risk_score: float


class RiskBucketOut(BaseModel):
    label: str
    count: int
    percentage: float


class DailyTrendPointOut(BaseModel):
    date: str
    legitimate: int
    spam: int
    high_risk: int


class ThreatCategoryCountOut(BaseModel):
    category: str
    count: int


class DashboardSummaryResponse(BaseModel):
    kpis: DashboardKpisOut
    risk_distribution: list[RiskBucketOut]
    daily_trend: list[DailyTrendPointOut]
    top_threat_categories: list[ThreatCategoryCountOut]
    recent_analyses: list[EmailAnalysisSummaryOut]
