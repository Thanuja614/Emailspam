"""Dashboard metrics, risk breakdown, time-series trends, and threat-category aggregations."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.models.analysis import EmailAnalysis, ThreatSignal
from app.schemas.analysis import EmailAnalysisSummaryOut
from app.schemas.dashboard import (
    DailyTrendPointOut,
    DashboardKpisOut,
    DashboardSummaryResponse,
    RiskBucketOut,
    ThreatCategoryCountOut,
)
from app.services.risk_scorer import RISK_HIGH, RISK_SAFE, RISK_SUSPICIOUS


class DashboardService:
    """Computes interactive dashboard analytics using dialect-portable SQL aggregations."""

    @staticmethod
    def get_summary(
        db: Session,
        *,
        user_id: int | None = None,
        trend_days: int = 14,
        recent_limit: int = 8,
    ) -> DashboardSummaryResponse:
        # Base filter: standard users view their own telemetry; None permits global summary.
        filters = [EmailAnalysis.user_id == user_id] if user_id is not None else []

        agg_stmt = select(
            func.count(EmailAnalysis.id),
            func.coalesce(func.sum(case((EmailAnalysis.ml_prediction == "spam", 1), else_=0)), 0),
            func.coalesce(func.sum(case((EmailAnalysis.risk_level == RISK_HIGH, 1), else_=0)), 0),
            func.coalesce(func.sum(case((EmailAnalysis.risk_level == RISK_SUSPICIOUS, 1), else_=0)), 0),
            func.coalesce(func.sum(case((EmailAnalysis.risk_level == RISK_SAFE, 1), else_=0)), 0),
            func.coalesce(func.avg(EmailAnalysis.composite_risk_score), 0.0),
        ).where(*filters)

        total, spam_count, high_count, med_count, safe_count, avg_score = db.execute(agg_stmt).one()
        total = int(total or 0)
        spam_count = int(spam_count or 0)
        high_count = int(high_count or 0)
        med_count = int(med_count or 0)
        safe_count = int(safe_count or 0)
        avg_score = round(float(avg_score or 0.0), 1)

        kpis = DashboardKpisOut(
            total_analyzed=total,
            spam_detected=spam_count,
            phishing_high_risk=high_count,
            legitimate_emails=safe_count,
            suspicious_medium_risk=med_count,
            avg_risk_score=avg_score,
        )

        denom = max(1, total)
        risk_distribution = [
            RiskBucketOut(
                label=RISK_SAFE,
                count=safe_count,
                percentage=round((safe_count / denom) * 100.0, 1) if total else 0.0,
            ),
            RiskBucketOut(
                label=RISK_SUSPICIOUS,
                count=med_count,
                percentage=round((med_count / denom) * 100.0, 1) if total else 0.0,
            ),
            RiskBucketOut(
                label=RISK_HIGH,
                count=high_count,
                percentage=round((high_count / denom) * 100.0, 1) if total else 0.0,
            ),
        ]

        # Build continuous 14-day trend using portable timestamp projection in Python
        # so grouping behaves identically across SQLite and PostgreSQL without dialect SQL.
        cutoff = datetime.now(timezone.utc) - timedelta(days=trend_days - 1)
        cutoff_day = cutoff.replace(hour=0, minute=0, second=0, microsecond=0)
        trend_rows = db.execute(
            select(
                EmailAnalysis.created_at,
                EmailAnalysis.ml_prediction,
                EmailAnalysis.risk_level,
            ).where(*filters, EmailAnalysis.created_at >= cutoff_day)
        ).all()

        day_buckets: dict[str, dict[str, int]] = {}
        for offset in range(trend_days):
            day_str = (cutoff_day + timedelta(days=offset)).strftime("%Y-%m-%d")
            day_buckets[day_str] = {"legitimate": 0, "spam": 0, "high_risk": 0}

        for created_at, ml_pred, risk_level in trend_rows:
            day_key = created_at.strftime("%Y-%m-%d")
            if day_key not in day_buckets:
                continue
            if risk_level == RISK_HIGH:
                day_buckets[day_key]["high_risk"] += 1
            elif ml_pred == "spam":
                day_buckets[day_key]["spam"] += 1
            else:
                day_buckets[day_key]["legitimate"] += 1

        daily_trend = [
            DailyTrendPointOut(date=day_key, **counts)
            for day_key, counts in day_buckets.items()
        ]

        # Top threat signal categories triggered across analyses
        sig_stmt = (
            select(ThreatSignal.category, func.count(ThreatSignal.id).label("cnt"))
            .join(EmailAnalysis, ThreatSignal.analysis_id == EmailAnalysis.id)
            .where(*filters)
            .group_by(ThreatSignal.category)
            .order_by(func.count(ThreatSignal.id).desc())
            .limit(7)
        )
        sig_rows = db.execute(sig_stmt).all()
        top_categories = [
            ThreatCategoryCountOut(category=cat.replace("_", " ").title(), count=int(cnt))
            for cat, cnt in sig_rows
        ]

        recent_rows = db.scalars(
            select(EmailAnalysis)
            .where(*filters)
            .order_by(EmailAnalysis.created_at.desc(), EmailAnalysis.id.desc())
            .limit(recent_limit)
        ).all()
        recent_analyses = [EmailAnalysisSummaryOut.model_validate(item) for item in recent_rows]

        return DashboardSummaryResponse(
            kpis=kpis,
            risk_distribution=risk_distribution,
            daily_trend=daily_trend,
            top_threat_categories=top_categories,
            recent_analyses=recent_analyses,
        )
