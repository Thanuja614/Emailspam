"""Unit tests for the headless scripts/scan_eml.py CLI scanner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.scan_eml import main as scan_main


pytestmark = pytest.mark.unit
SAMPLES_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "samples"


def test_cli_scan_samples_json_and_fail_exit_code(
    trained_test_models: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = scan_main([str(SAMPLES_DIR), "--json", "--fail-on-high-risk"])
    captured = capsys.readouterr().out
    payload = json.loads(captured)
    assert len(payload) == 3
    assert exit_code == 2

    phish = next(item for item in payload if "phishing_credential_trap" in item["file"])
    assert phish["risk_level"] == "High Risk / Potential Phishing"
    assert all(u.startswith("hxxp") for u in phish["defanged_urls"])

    legit_exit = scan_main([str(SAMPLES_DIR / "legit_newsletter.eml"), "--fail-on-high-risk"])
    assert legit_exit == 0
