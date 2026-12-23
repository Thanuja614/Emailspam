"""Unit tests for the headless scripts/benchmark_pipeline.py telemetry runner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.benchmark_pipeline import main as benchmark_main, run_benchmark


pytestmark = pytest.mark.unit
SAMPLES_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "samples"


def test_benchmark_cli_json_and_telemetry_bounds(
    trained_test_models: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify benchmark CLI runs across isolated test models and prints valid JSON metrics."""
    exit_code = benchmark_main(["--target", str(SAMPLES_DIR), "--iterations", "2", "--json"])
    assert exit_code == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["files_per_iteration"] == 3
    assert payload["emails_benchmarked"] == 6
    assert payload["ml_model_loaded"] is True
    assert payload["min_ms"] <= payload["p50_ms"] <= payload["max_ms"]
    assert payload["mean_ms"] > 0.0
    assert payload["throughput_emails_per_sec"] > 0.0

    with pytest.raises(ValueError, match="iterations"):
        run_benchmark(SAMPLES_DIR, iterations=0, model_dir=trained_test_models)
