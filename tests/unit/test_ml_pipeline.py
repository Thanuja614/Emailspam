"""Unit tests for dataset cleaning, leakage prevention, model evaluation, integrity checks, and inference."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from app.exceptions import ModelIntegrityError
from app.ml.dataset_loader import clean_and_deduplicate_dataframe, split_leakage_free
from app.ml.predictor import SpamPredictor
from app.ml.registry import load_manifest, verify_and_load_pipeline
from app.ml.trainer import train_and_evaluate_all


pytestmark = pytest.mark.unit


def test_cleaning_deduplication_and_zero_leakage() -> None:
    spam_rows = [
        {"text": f"Win free cash prize lottery offer #{i} click http://promo.example/{i}", "label": 1, "source": "s"}
        for i in range(15)
    ]
    ham_rows = [
        {"text": f"Engineering architecture meeting notes #{i} for database planning", "label": 0, "source": "h"}
        for i in range(15)
    ]
    dirty_rows = spam_rows + ham_rows + [
        {"text": None, "label": 1, "source": "dirty"},
        {"text": "short", "label": 0, "source": "dirty"},
        # Exact duplicate of item #0 (with whitespace/casing noise) must be collapsed before split.
        {"text": "  WIN free cash prize lottery offer #0 click http://promo.example/0  ", "label": 1, "source": "dup"},
    ]
    raw_df = pd.DataFrame(dirty_rows)
    cleaned, dups = clean_and_deduplicate_dataframe(raw_df)
    assert dups == 1
    assert len(cleaned) == 30

    prepared = split_leakage_free(raw_df, test_size=0.2, random_state=42)
    assert set(prepared.X_train).isdisjoint(set(prepared.X_test))


def test_trainer_manifest_checksum_integrity_and_predictor(tmp_path: Path) -> None:
    rows = [
        {"text": f"Claim your $10000 cash bonus winner click bit.ly/win{i}", "label": 1, "source": "unit"}
        for i in range(16)
    ] + [
        {"text": f"Quarterly engineering sprint review agenda item {i} notes", "label": 0, "source": "unit"}
        for i in range(16)
    ]
    prepared = split_leakage_free(pd.DataFrame(rows), test_size=0.25, random_state=42)
    manifest = train_and_evaluate_all(prepared, tmp_path, max_features=500, min_df=1)
    assert len(manifest.models) == 3
    assert {m.algorithm_name for m in manifest.models} == {
        "naive_bayes",
        "logistic_regression",
        "random_forest",
    }
    for m in manifest.models:
        assert 0.0 <= m.accuracy <= 1.0
        assert 0.0 <= m.f1_score <= 1.0

    predictor = SpamPredictor(model_dir=tmp_path)
    assert predictor.load_or_reload() is True
    res = predictor.predict("WINNER CASH BONUS", "Claim your $10000 cash reward click bit.ly/win99")
    assert res.model_loaded is True
    assert res.prediction_label in {"spam", "legitimate"}
    assert 0.0 <= res.spam_probability <= 1.0
    assert 50.0 <= res.model_confidence <= 100.0
    assert isinstance(res.top_tokens, list)

    # Tamper with a serialized artifact and verify SHA-256 integrity enforcement blocks unpickling.
    loaded_manifest = load_manifest(tmp_path)
    assert loaded_manifest is not None
    target_entry = loaded_manifest.models[0]
    (tmp_path / target_entry.artifact_filename).write_bytes(b"corrupted-tampered-bytes")
    with pytest.raises(ModelIntegrityError):
        verify_and_load_pipeline(tmp_path, target_entry)


def test_predictor_handles_untrained_directory_without_fake_scores(tmp_path: Path) -> None:
    predictor = SpamPredictor(model_dir=tmp_path)
    assert predictor.load_or_reload() is False
    res = predictor.predict("Test Subject", "Test body text")
    assert res.model_loaded is False
    assert res.prediction_label == "untrained"
    assert res.model_confidence == 0.0
