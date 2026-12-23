"""Decision-threshold sensitivity and cost trade-off analyzer for binary spam classifiers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence


@dataclass(frozen=True)
class ThresholdPoint:
    """Operating-point metrics evaluated at one spam probability cutoff."""

    threshold: float
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    false_negative_rate: float


@dataclass(frozen=True)
class ThresholdCalibrationReport:
    """Sweep summary highlighting balanced-F1 and high-recall SOC operating points."""

    sample_count: int
    positive_count: int
    negative_count: int
    best_f1_threshold: float
    high_recall_threshold: float | None
    points: list[ThresholdPoint]


def _safe_div(numerator: float, denominator: float) -> float:
    return round(numerator / denominator, 4) if denominator > 0 else 0.0


def evaluate_threshold_sweep(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    *,
    thresholds: Sequence[float] | None = None,
    min_recall_target: float = 0.90,
) -> ThresholdCalibrationReport:
    """Sweep probability thresholds on held-out scores without mutating or retraining models."""
    if len(y_true) != len(y_prob) or not y_true:
        raise ValueError("y_true and y_prob must be non-empty sequences of equal length.")
    if not (0.0 < min_recall_target <= 1.0):
        raise ValueError("min_recall_target must lie within (0.0, 1.0].")

    labels = [int(v) for v in y_true]
    probs = [float(p) for p in y_prob]
    if any(v not in (0, 1) for v in labels):
        raise ValueError("y_true values must be binary labels (0 or 1).")
    if any(p < 0.0 or p > 1.0 for p in probs):
        raise ValueError("y_prob values must be normalized probabilities within [0.0, 1.0].")

    sweep = sorted(thresholds or (0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90))
    if not sweep or any(t <= 0.0 or t >= 1.0 for t in sweep):
        raise ValueError("All threshold candidates must be strictly between 0.0 and 1.0.")

    points: list[ThresholdPoint] = []
    for raw_t in sweep:
        t = round(float(raw_t), 4)
        tp = fp = tn = fn = 0
        for label, prob in zip(labels, probs, strict=True):
            pred = 1 if prob >= t else 0
            if pred == 1 and label == 1:
                tp += 1
            elif pred == 1 and label == 0:
                fp += 1
            elif pred == 0 and label == 0:
                tn += 1
            else:
                fn += 1

        acc = _safe_div(tp + tn, len(labels))
        prec = _safe_div(tp, tp + fp)
        rec = _safe_div(tp, tp + fn)
        f1 = _safe_div(2.0 * prec * rec, prec + rec) if (prec + rec) > 0 else 0.0
        fpr = _safe_div(fp, fp + tn)
        fnr = _safe_div(fn, fn + tp)
        points.append(
            ThresholdPoint(
                threshold=t,
                true_positives=tp,
                false_positives=fp,
                true_negatives=tn,
                false_negatives=fn,
                accuracy=acc,
                precision=prec,
                recall=rec,
                f1_score=f1,
                false_positive_rate=fpr,
                false_negative_rate=fnr,
            )
        )

    best_f1_pt = max(points, key=lambda p: (p.f1_score, p.precision, -p.threshold))
    recall_candidates = [p for p in points if p.recall >= min_recall_target]
    high_recall_pt = (
        min(recall_candidates, key=lambda p: (p.false_positive_rate, -p.threshold))
        if recall_candidates
        else None
    )

    pos_count = sum(labels)
    return ThresholdCalibrationReport(
        sample_count=len(labels),
        positive_count=pos_count,
        negative_count=len(labels) - pos_count,
        best_f1_threshold=best_f1_pt.threshold,
        high_recall_threshold=high_recall_pt.threshold if high_recall_pt else None,
        points=points,
    )
