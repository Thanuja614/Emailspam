"""Health, Kubernetes liveness/readiness probes, and Prometheus metrics router."""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import __version__
from app.config import Settings, get_settings
from app.database import get_db, ping_database
from app.ml.predictor import get_spam_predictor
from app.models.analysis import EmailAnalysis
from app.models.user import User
from app.services.risk_scorer import RISK_HIGH


router = APIRouter(prefix="/health", tags=["Health"])
_BOOT_TIME = time.monotonic()


def _prom_escape(value: str) -> str:
    """Escape backslashes, newlines, and double quotes for Prometheus label safety."""
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


@router.get("", summary="Application health summary")
def health_check(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, object]:
    db_ok = ping_database(db)
    predictor = get_spam_predictor()
    return {
        "status": "healthy" if db_ok else "degraded",
        "version": __version__,
        "environment": settings.APP_ENV,
        "database_connected": db_ok,
        "database_dialect": "sqlite" if settings.is_sqlite else "postgresql",
        "ml_model_loaded": predictor.is_loaded,
        "active_ml_model": predictor.active_algorithm_name,
        "uptime_seconds": round(time.monotonic() - _BOOT_TIME, 1),
    }


@router.get("/live", summary="Kubernetes process liveness probe")
def liveness_probe() -> dict[str, object]:
    """Verify the FastAPI event loop and worker process are responsive without blocking on I/O."""
    return {
        "status": "alive",
        "version": __version__,
        "uptime_seconds": round(time.monotonic() - _BOOT_TIME, 1),
    }


@router.get("/ready", summary="Kubernetes dependency readiness probe")
def readiness_probe(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> JSONResponse:
    """Verify database connectivity before accepting routed traffic; returns HTTP 503 if unavailable."""
    db_ok = ping_database(db)
    predictor = get_spam_predictor()
    payload = {
        "status": "ready" if db_ok else "not_ready",
        "version": __version__,
        "database_connected": db_ok,
        "database_dialect": "sqlite" if settings.is_sqlite else "postgresql",
        "ml_model_loaded": predictor.is_loaded,
        "active_ml_model": predictor.active_algorithm_name,
    }
    code = status.HTTP_200_OK if db_ok else status.HTTP_503_SERVICE_UNAVAILABLE
    return JSONResponse(status_code=code, content=payload)


@router.get(
    "/metrics",
    response_class=PlainTextResponse,
    summary="Prometheus plain-text operational telemetry",
)
def prometheus_metrics(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> PlainTextResponse:
    """Expose aggregate non-PII counters and gauges in Prometheus 0.0.4 exposition text format."""
    db_ok = ping_database(db)
    predictor = get_spam_predictor()
    uptime = round(time.monotonic() - _BOOT_TIME, 3)

    total_users = 0
    total_analyses = 0
    high_risk_analyses = 0
    spam_analyses = 0
    avg_processing_ms = 0.0

    if db_ok:
        total_users = int(db.scalar(select(func.count(User.id))) or 0)
        total_analyses = int(db.scalar(select(func.count(EmailAnalysis.id))) or 0)
        high_risk_analyses = int(
            db.scalar(select(func.count(EmailAnalysis.id)).where(EmailAnalysis.risk_level == RISK_HIGH)) or 0
        )
        spam_analyses = int(
            db.scalar(select(func.count(EmailAnalysis.id)).where(EmailAnalysis.ml_prediction == "spam")) or 0
        )
        avg_val = db.scalar(select(func.avg(EmailAnalysis.processing_ms)))
        avg_processing_ms = round(float(avg_val), 3) if avg_val is not None else 0.0

    lines = [
        "# HELP espd_app_info Static application metadata gauge.",
        "# TYPE espd_app_info gauge",
        (
            f'espd_app_info{{version="{_prom_escape(__version__)}",'
            f'environment="{_prom_escape(settings.APP_ENV)}",'
            f'active_model="{_prom_escape(predictor.active_algorithm_name)}"}} 1'
        ),
        "# HELP espd_uptime_seconds Application uptime in seconds since router load.",
        "# TYPE espd_uptime_seconds gauge",
        f"espd_uptime_seconds {uptime}",
        "# HELP espd_db_up Database connectivity probe status (1=up, 0=down).",
        "# TYPE espd_db_up gauge",
        f"espd_db_up {1 if db_ok else 0}",
        "# HELP espd_ml_model_loaded Active ML spam classifier readiness (1=loaded, 0=unloaded).",
        "# TYPE espd_ml_model_loaded gauge",
        f"espd_ml_model_loaded {1 if predictor.is_loaded else 0}",
        "# HELP espd_users_total Registered user accounts count.",
        "# TYPE espd_users_total gauge",
        f"espd_users_total {total_users}",
        "# HELP espd_analyses_total Total persisted email analyses.",
        "# TYPE espd_analyses_total counter",
        f"espd_analyses_total {total_analyses}",
        "# HELP espd_analyses_high_risk_total Total analyses classified as High Risk / Potential Phishing.",
        "# TYPE espd_analyses_high_risk_total counter",
        f"espd_analyses_high_risk_total {high_risk_analyses}",
        "# HELP espd_analyses_spam_total Total analyses flagged as spam by active ML classifier.",
        "# TYPE espd_analyses_spam_total counter",
        f"espd_analyses_spam_total {spam_analyses}",
        "# HELP espd_avg_processing_ms Average email analysis processing latency in milliseconds.",
        "# TYPE espd_avg_processing_ms gauge",
        f"espd_avg_processing_ms {avg_processing_ms}",
        "",
    ]
    return PlainTextResponse(
        content="\n".join(lines),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )
