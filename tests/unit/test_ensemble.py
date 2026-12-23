"""Unit tests for soft-voting multi-classifier ensemble blending."""

from __future__ import annotations

import pytest

from app.ml.ensemble import combine_model_probabilities


pytestmark = pytest.mark.unit


def test_unanimous_and_split_decision_consensus() -> None:
    """Verify unanimous spam verdicts, weighted voting preference, and split disagreement tracking."""
    unanimous = combine_model_probabilities(
        {"logistic_regression": 0.91, "naive_bayes": 0.86, "random_forest": 0.82}
    )
    assert unanimous.predicted_label == "spam"
    assert unanimous.consensus == "unanimous_spam"
    assert unanimous.weighted_spam_probability == pytest.approx(0.8633, abs=1e-3)

    split = combine_model_probabilities(
        {"logistic_regression": 0.80, "naive_bayes": 0.30},
        weights={"logistic_regression": 3.0, "naive_bayes": 1.0},
    )
    assert split.consensus == "split_decision"
    assert split.predicted_label == "spam"
    assert split.disagreement_std > 0.20


def test_ensemble_rejects_empty_or_invalid_probabilities() -> None:
    """Reject empty maps or probabilities outside [0.0, 1.0]."""
    with pytest.raises(ValueError, match="at least one"):
        combine_model_probabilities({})
    with pytest.raises(ValueError, match="bounds"):
        combine_model_probabilities({"lr": 1.25})
