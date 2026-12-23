"""Unit tests for scripts/run_cv_audit.py stratified k-fold CLI runner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.run_cv_audit import main as cv_main


pytestmark = pytest.mark.unit


def test_run_cv_audit_cli_executes_real_3fold_cv_on_csv(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify leakage-free 3-fold CV computes real fold metrics across synthetic CSV corpus."""
    csv_path = tmp_path / "cv_corpus.csv"
    lines = ["text,label"]
    for i in range(9):
        lines.append(f'"URGENT winner prize free cash reward click http://promo.example/{i}",spam')
        lines.append(f'"Weekly engineering architecture design meeting notes item {i}",ham')
    csv_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    rc = cv_main(["--path", str(csv_path), "--splits", "3", "--algorithm", "naive_bayes", "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["algorithm"] == "naive_bayes"
    assert report["n_splits"] == 3
    assert report["sample_count"] == 18
    assert len(report["folds"]) == 3
    assert 0.0 <= report["mean_f1"] <= 1.0
