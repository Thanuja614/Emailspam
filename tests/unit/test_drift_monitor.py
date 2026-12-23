"""Unit tests for Population Stability Index (PSI) score drift monitoring."""

from __future__ import annotations

import pytest

from app.ml.drift_monitor import compute_probability_psi


pytestmark = pytest.mark.unit


def test_identical_distributions_report_stable_zero_psi() -> None:
    """Identical baseline and live probability batches yield ~0 PSI and stable status."""
    probs = [0.05, 0.12, 0.25, 0.48, 0.63, 0.85, 0.94] * 3
    report = compute_probability_psi(probs, probs)
    assert report.psi == 0.0
    assert report.mean_shift == 0.0
    assert report.drift_status == "stable"
    assert len(report.bin_details) == 5


def test_shifted_attack_wave_triggers_significant_drift() -> None:
    """Heavy shift from clean traffic toward high spam probabilities triggers significant_drift."""
    baseline = [0.05, 0.08, 0.12, 0.15, 0.22, 0.10, 0.04, 0.18]
    attack_wave = [0.82, 0.88, 0.91, 0.95, 0.97, 0.85, 0.92, 0.99]
    report = compute_probability_psi(baseline, attack_wave)
    assert report.psi >= 0.25
    assert report.drift_status == "significant_drift"
    assert report.mean_shift > 0.5

    with pytest.raises(ValueError, match="non-empty"):
        compute_probability_psi([], [0.5])
