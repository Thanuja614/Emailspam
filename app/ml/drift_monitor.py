"""Population Stability Index (PSI) probability drift monitor for production scoring."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class DriftReport:
    """Quantified shift between reference calibration probabilities and live scores."""

    baseline_count: int
    current_count: int
    psi: float
    mean_shift: float
    drift_status: str  # "stable" | "moderate_shift" | "significant_drift"
    bin_details: list[dict[str, float]]


_DEFAULT_BIN_EDGES: tuple[float, ...] = (0.0, 0.2, 0.4, 0.6, 0.8, 1.0001)
_EPSILON = 1e-4


def _bin_proportions(values: Sequence[float], edges: Sequence[float]) -> list[float]:
    counts = [0] * (len(edges) - 1)
    for raw_val in values:
        val = float(raw_val)
        if val < 0.0 or val > 1.0:
            raise ValueError("Probabilities must lie within [0.0, 1.0].")
        for idx in range(len(edges) - 1):
            if edges[idx] <= val < edges[idx + 1]:
                counts[idx] += 1
                break
    total = float(len(values))
    return [max(_EPSILON, count / total) for count in counts]


def compute_probability_psi(
    baseline_probs: Sequence[float],
    current_probs: Sequence[float],
) -> DriftReport:
    """Compute Population Stability Index (PSI) across fixed probability decile bands."""
    if not baseline_probs or not current_probs:
        raise ValueError("Both baseline_probs and current_probs must be non-empty.")

    base_dist = _bin_proportions(baseline_probs, _DEFAULT_BIN_EDGES)
    curr_dist = _bin_proportions(current_probs, _DEFAULT_BIN_EDGES)

    psi_total = 0.0
    details: list[dict[str, float]] = []
    for idx, (exp_p, act_p) in enumerate(zip(base_dist, curr_dist, strict=True)):
        contribution = (act_p - exp_p) * math.log(act_p / exp_p)
        psi_total += contribution
        details.append(
            {
                "bin_low": round(_DEFAULT_BIN_EDGES[idx], 2),
                "bin_high": round(min(1.0, _DEFAULT_BIN_EDGES[idx + 1]), 2),
                "baseline_pct": round(exp_p * 100.0, 2),
                "current_pct": round(act_p * 100.0, 2),
                "psi_contribution": round(contribution, 4),
            }
        )

    psi_rounded = round(psi_total, 4)
    base_mean = sum(baseline_probs) / len(baseline_probs)
    curr_mean = sum(current_probs) / len(current_probs)
    shift = round(curr_mean - base_mean, 4)

    if psi_rounded >= 0.25:
        status = "significant_drift"
    elif psi_rounded >= 0.10:
        status = "moderate_shift"
    else:
        status = "stable"

    return DriftReport(
        baseline_count=len(baseline_probs),
        current_count=len(current_probs),
        psi=psi_rounded,
        mean_shift=shift,
        drift_status=status,
        bin_details=details,
    )
