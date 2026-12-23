"""Unit tests for OASIS SARIF 2.1.0 output formatter."""

from __future__ import annotations

import pytest

from app.exporters.sarif_exporter import generate_sarif_report
from app.schemas.analysis import ThreatSignalOut
from tests.unit.test_sigma_exporter import _make_detail


pytestmark = pytest.mark.unit


def test_sarif_report_follows_2_1_0_schema_with_rules_and_results() -> None:
    """Verify SARIF 2.1.0 runs/tool/results map signals without duplicate rule definitions."""
    detail = _make_detail().model_copy(
        update={
            "signals": [
                ThreatSignalOut(
                    category="credential_harvesting",
                    severity="critical",
                    indicator_name="password_or_mfa_request",
                    matched_excerpt="verify password",
                    weight=32.0,
                    explanation="Solicits password or MFA token.",
                ),
                ThreatSignalOut(
                    category="credential_harvesting",
                    severity="critical",
                    indicator_name="password_or_mfa_request",
                    matched_excerpt="confirm login",
                    weight=32.0,
                    explanation="Solicits password or MFA token.",
                ),
            ]
        }
    )

    sarif = generate_sarif_report(detail)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "SentinelMail"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert len(run["results"]) == 2
    assert run["results"][0]["ruleId"] == "SENTINEL-PASSWORD_OR_MFA_REQUEST"
    assert run["results"][0]["level"] == "error"
