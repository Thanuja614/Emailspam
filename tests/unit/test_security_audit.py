"""Unit tests for scripts/security_audit.py configuration and ML artifact checksum checks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.security_audit import main as audit_main, run_security_audit


pytestmark = pytest.mark.unit


def test_security_audit_passes_on_valid_isolated_env(
    trained_test_models: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify CLI reports pass/0 exit status when test keys and manifest digests match."""
    exit_code = audit_main(["--json"])
    assert exit_code == 0

    report = json.loads(capsys.readouterr().out)
    assert report["overall_status"] == "pass"
    assert report["fail_count"] == 0
    checks = {item["check"]: item["status"] for item in report["checks"]}
    assert checks["ml_manifest_integrity"] == "pass"
    assert checks["cryptographic_keys"] == "pass"


def test_security_audit_detects_missing_or_tampered_manifest(tmp_path: Path, trained_test_models: Path) -> None:
    """Verify tamper or missing model_manifest.json flags fail and triggers non-zero exit code."""
    empty_dir = tmp_path / "no_models"
    empty_dir.mkdir(parents=True, exist_ok=True)
    missing_report = run_security_audit(model_dir=empty_dir)
    assert missing_report["overall_status"] == "fail"
    assert missing_report["fail_count"] == 1

    # Tamper one serialized model artifact to confirm SHA-256 mismatch is caught
    joblibs = list(trained_test_models.glob("*.joblib"))
    assert joblibs
    joblibs[0].write_bytes(b"corrupted-tampered-bytes")
    tamper_report = run_security_audit(model_dir=trained_test_models)
    assert tamper_report["overall_status"] == "fail"
    assert "SHA-256 mismatch" in tamper_report["checks"][0]["details"]
