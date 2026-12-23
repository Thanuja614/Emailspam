"""Unit tests for Business Email Compromise (BEC) pretext and bank-diversion profiling."""

from __future__ import annotations

import pytest

from app.intelligence.bec_profiler import profile_bec_indicators


pytestmark = pytest.mark.unit


def test_detects_compound_bec_wire_fraud_and_secrecy_pressure() -> None:
    """High BEC score emitted when bank-routing updates combine with secrecy pressure."""
    res = profile_bec_indicators(
        "Confidential task - Urgent wire",
        "Are you available at your desk? I am in a meeting right now so reply by email only and keep this confidential. "
        "Please process this payment using our new bank details and updated IBAN routing number.",
    )
    assert res.bec_score >= 90.0
    assert res.contains_bank_identifier is True
    assert res.contains_secrecy_pressure is True
    assert "bank_account_diversion" in res.detected_tactics
    assert "out_of_band_secrecy_pressure" in res.detected_tactics


def test_benign_finance_notification_scores_zero() -> None:
    """Routine sprint or engineering updates trigger zero BEC tactics."""
    res = profile_bec_indicators(
        "Weekly Sprint Review Notes",
        "Hi team, please review our engineering pull request schedule for next Tuesday.",
    )
    assert res.bec_score == 0.0
    assert res.detected_tactics == []
