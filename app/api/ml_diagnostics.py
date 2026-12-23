"""REST API endpoints for ML probability drift monitoring and threshold calibration."""

from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_current_auth, verify_api_csrf
from app.database import get_db
from app.ml.calibrator import evaluate_threshold_sweep
from app.ml.drift_monitor import compute_probability_psi
from app.ml.predictor import get_spam_predictor
from app.models.analysis import EmailAnalysis


router = APIRouter(prefix="/ml", tags=["Machine Learning Diagnostics"])


class ThresholdSweepRequest(BaseModel):
    """Caller-supplied holdout labels and classifier probabilities for threshold calibration."""

    model_config = ConfigDict(extra="forbid")

    y_true: list[int] = Field(min_length=2, max_length=10_000)
    y_prob: list[float] = Field(min_length=2, max_length=10_000)
    thresholds: list[float] | None = Field(default=None, max_length=25)
    min_recall_target: float = Field(default=0.90, gt=0.0, le=1.0)


@router.get("/diagnostics", summary="Inspect active ML status and probability PSI drift across persisted analyses")
def get_ml_diagnostics(
    ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Evaluate PSI probability shift across the caller's historical analyses without fake telemetry."""
    predictor = get_spam_predictor()
    probs = list(
        db.scalars(
            select(EmailAnalysis.ml_spam_probability)
            .where(EmailAnalysis.user_id == ctx.user.id)
            .order_by(EmailAnalysis.created_at.asc(), EmailAnalysis.id.asc())
            .limit(500)
        ).all()
    )

    drift_payload: dict[str, object] | None = None
    if len(probs) >= 6:
        mid = len(probs) // 2
        drift_report = compute_probability_psi(probs[:mid], probs[mid:])
        drift_payload = asdict(drift_report)

    return {
        "ml_model_loaded": predictor.is_loaded,
        "active_algorithm": predictor.active_algorithm_name,
        "persisted_sample_count": len(probs),
        "drift_status": drift_payload["drift_status"] if drift_payload else "insufficient_samples",
        "drift_report": drift_payload,
    }


@router.post(
    "/threshold-sweep",
    dependencies=[Depends(verify_api_csrf)],
    summary="Run ROC/precision-recall sensitivity calibration on holdout probability scores",
)
def run_threshold_sweep(
    payload: ThresholdSweepRequest,
    _ctx: AuthContext = Depends(get_current_auth),
) -> dict[str, object]:
    try:
        report = evaluate_threshold_sweep(
            payload.y_true,
            payload.y_prob,
            thresholds=payload.thresholds,
            min_recall_target=payload.min_recall_target,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    return asdict(report)
