"""Soft-voting meta-ensemble combiner with inter-classifier disagreement telemetry."""

from __future__ import annotations

import statistics
from dataclasses import dataclass


@dataclass(frozen=True)
class EnsembleVoteResult:
    """Weighted multi-model ensemble probability and model consensus indicator."""

    weighted_spam_probability: float
    predicted_label: str  # "spam" | "legitimate"
    model_count: int
    disagreement_std: float
    consensus: str  # "unanimous_spam" | "unanimous_legitimate" | "split_decision"
    per_model_probs: dict[str, float]


def combine_model_probabilities(
    model_probs: dict[str, float],
    *,
    weights: dict[str, float] | None = None,
    threshold: float = 0.50,
) -> EnsembleVoteResult:
    """Aggregate calibrated probabilities across classifiers and measure disagreement variance."""
    if not model_probs:
        raise ValueError("model_probs must contain at least one classifier score.")

    weighted_sum = 0.0
    total_weight = 0.0
    probs_list: list[float] = []

    for name, raw_p in model_probs.items():
        prob = float(raw_p)
        if not (0.0 <= prob <= 1.0):
            raise ValueError(f"Probability for '{name}' out of [0.0, 1.0] bounds.")
        w = float(weights.get(name, 1.0)) if weights else 1.0
        if w < 0.0:
            raise ValueError(f"Ensemble weight for '{name}' must be non-negative.")
        weighted_sum += prob * w
        total_weight += w
        probs_list.append(prob)

    if total_weight <= 0.0:
        raise ValueError("Total ensemble weight must be strictly positive.")

    blended = round(weighted_sum / total_weight, 4)
    label = "spam" if blended >= threshold else "legitimate"
    std_val = round(statistics.pstdev(probs_list), 4) if len(probs_list) > 1 else 0.0

    binary_votes = {p >= threshold for p in probs_list}
    if len(binary_votes) == 1:
        consensus = "unanimous_spam" if True in binary_votes else "unanimous_legitimate"
    else:
        consensus = "split_decision"

    return EnsembleVoteResult(
        weighted_spam_probability=blended,
        predicted_label=label,
        model_count=len(model_probs),
        disagreement_std=std_val,
        consensus=consensus,
        per_model_probs={k: round(float(v), 4) for k, v in model_probs.items()},
    )
