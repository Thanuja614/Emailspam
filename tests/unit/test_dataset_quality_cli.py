"""Unit tests for scripts/check_dataset_quality.py CSV corpus audit tool."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.check_dataset_quality import audit_csv_dataset, main as quality_main


pytestmark = pytest.mark.unit


def test_dataset_quality_audit_counts_duplicates_and_class_balance(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify duplicate SHA-256 counting, bad label filtering, and JSON CLI telemetry."""
    csv_file = tmp_path / "sample_corpus.csv"
    csv_file.write_text(
        "text,label\n"
        '"URGENT win free cash prize click http://promo.example",spam\n'
        '"urgent win free cash prize click http://promo.example",1\n'
        '"Weekly sprint architecture meeting agenda on Thursday",ham\n'
        '"Short",0\n'
        '"Valid body with bad label",unknown_tag\n',
        encoding="utf-8",
    )

    rc = quality_main(["--path", str(csv_file), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["total_rows"] == 5
    assert payload["missing_or_short_text_rows"] == 1
    assert payload["invalid_label_rows"] == 1
    assert payload["duplicate_rows_detected"] == 1
    assert payload["unique_valid_rows"] == 2
    assert payload["spam_count"] == 1
    assert payload["legitimate_count"] == 1
    assert payload["spam_percentage"] == 50.0


def test_dataset_quality_audit_rejects_missing_columns(tmp_path: Path) -> None:
    """Reject CSV files lacking expected text or label headers."""
    bad_csv = tmp_path / "bad_headers.csv"
    bad_csv.write_text("col_a,col_b\nfoo,bar\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must contain columns"):
        audit_csv_dataset(bad_csv)
