"""Health and readiness probe API router."""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app import __version__
from app.config import Settings, get_settings
from app.database import get_db, ping_database
from app.ml.predictor import get_spam_predictor


router = APIRouter(prefix="/health", tags=["Health"])
_BOOT_TIME = time.monotonic()


@router.get("", summary="Application liveness and readiness probe")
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
