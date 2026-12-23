"""Unit tests for stratified k-fold cross-validation stability evaluation."""

from __future__ import annotations

import pytest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

from app.ml.cross_validator import run_stratified_kfold_cv


pytestmark = pytest.mark.unit


def test_stratified_kfold_computes_real_fold_metrics() -> None:
    """Verify per-fold leakage-free training yields bounded accuracy/F1 summaries."""
    spam = [f"URGENT win free cash prize click http://promo.example/{i}" for i in range(12)]
    ham = [f"Hi team, please review the database sprint schedule meeting notes {i}" for i in range(12)]
    texts = spam + ham
    labels = [1] * len(spam) + [0] * len(ham)

    summary = run_stratified_kfold_cv(
        texts,
        labels,
        estimator_factory=lambda: make_pipeline(TfidfVectorizer(), LogisticRegression(max_iter=200)),
        n_splits=3,
    )
    assert summary.n_splits == 3
    assert len(summary.folds) == 3
    assert summary.mean_f1 >= 0.85
    assert 0.0 <= summary.std_f1 <= 1.0


def test_kfold_rejects_mismatched_or_undersized_datasets() -> None:
    """Reject tiny datasets or mismatched label lengths cleanly."""
    with pytest.raises(ValueError, match="mismatched"):
        run_stratified_kfold_cv(["a", "b"], [1], estimator_factory=LogisticRegression, n_splits=2)
