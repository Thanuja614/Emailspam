"""Unit tests for binary classification threshold sensitivity calibration."""

from __future__ import annotations

import pytest

from app.ml.calibrator import evaluate_threshold_sweep


pytestmark = pytest.mark.unit


def test_threshold_sweep_monotonic_tradeoffs_and_optimal_points() -> None:
    """Verify recall and false-positive rate decay monotonically as thresholds rise."""
    y_true = [0, 0, 0, 0, 1, 1, 1, 1]
    y_prob = [0.05, 0.22, 0.44, 0.62, 0.55, 0.71, 0.88, 0.96]

    report = evaluate_threshold_sweep(
        y_true,
        y_prob,
        thresholds=[0.20, 0.50, 0.70, 0.90],
        min_recall_target=0.75,
    )
    assert report.sample_count == 8
    assert report.positive_count == 4
    assert report.negative_count == 4
    assert len(report.points) == 4

    recalls = [pt.recall for pt in report.points]
    fprs = [pt.false_positive_rate for pt in report.points]
    assert recalls == sorted(recalls, reverse=True)
    assert fprs == sorted(fprs, reverse=True)
    assert report.best_f1_threshold == 0.50
    assert report.high_recall_threshold == 0.70


def test_threshold_sweep_validation_rejects_bad_inputs() -> None:
    """Reject empty inputs, mismatched array lengths, invalid labels, or out-of-range cutoffs."""
    with pytest.raises(ValueError, match="equal length"):
        evaluate_threshold_sweep([], [])
    with pytest.raises(ValueError, match="equal length"):
        evaluate_threshold_sweep([0, 1], [0.5])
    with pytest.raises(ValueError, match="binary labels"):
        evaluate_threshold_sweep([0, 2], [0.1, 0.9])
    with pytest.raises(ValueError, match="probabilities"):
        evaluate_threshold_sweep([0, 1], [0.1, 1.2])
    with pytest.raises(ValueError, match="threshold candidates"):
        evaluate_threshold_sweep([0, 1], [0.1, 0.9], thresholds=[0.0, 0.5])
