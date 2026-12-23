"""Machine learning model evaluation and comparison endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_current_auth
from app.database import get_db
from app.schemas.ml import ModelComparisonResponse
from app.services.admin_service import AdminService


router = APIRouter(prefix="/ml", tags=["Machine Learning"])


@router.get("/models", response_model=ModelComparisonResponse, summary="Inspect trained ML model metrics")
def list_ml_models(
    _ctx: AuthContext = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> ModelComparisonResponse:
    return AdminService.get_model_comparison(db)
