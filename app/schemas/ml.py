"""Pydantic schemas for machine learning model comparison and evaluation metrics."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class ModelMetricOut(BaseModel):
    id: int | None = None
    algorithm_name: str
    display_name: str
    version_tag: str
    accuracy: float
    precision_score: float
    recall_score: float
    f1_score: float
    roc_auc: float | None
    confusion_matrix: list[list[int]]
    dataset_sources: list[str]
    train_samples: int
    test_samples: int
    is_active: bool
    artifact_sha256: str
    trained_at: datetime | None = None


class ModelComparisonResponse(BaseModel):
    active_algorithm: str
    models_loaded: bool
    models: list[ModelMetricOut]
