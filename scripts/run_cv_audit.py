"""Stratified k-fold cross-validation CLI runner for CSV email spam/phishing corpora."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import asdict
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import make_pipeline

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.ml.cross_validator import run_stratified_kfold_cv  # noqa: E402
from scripts.check_dataset_quality import _normalize_binary_label  # noqa: E402


def _make_estimator(algorithm: str):
    vectorizer = TfidfVectorizer(max_features=10_000, ngram_range=(1, 2), sublinear_tf=True)
    if algorithm == "naive_bayes":
        return make_pipeline(vectorizer, MultinomialNB(alpha=0.5))
    return make_pipeline(vectorizer, LogisticRegression(max_iter=300, class_weight="balanced"))


def evaluate_csv_kfold(
    csv_path: Path,
    *,
    splits: int = 5,
    algorithm: str = "logistic_regression",
    text_column: str = "text",
    label_column: str = "label",
) -> dict[str, object]:
    """Load labeled CSV corpus, run leakage-free k-fold CV, and return JSON-serializable summary."""
    texts: list[str] = []
    labels: list[int] = []

    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            raw_text = str(row.get(text_column) or "").strip()
            label = _normalize_binary_label(row.get(label_column))
            if len(raw_text) >= 10 and label is not None:
                texts.append(raw_text)
                labels.append(label)

    summary = run_stratified_kfold_cv(
        texts,
        labels,
        estimator_factory=lambda: _make_estimator(algorithm),
        n_splits=splits,
    )
    payload = asdict(summary)
    payload["algorithm"] = algorithm
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run stratified k-fold ML evaluation over a CSV corpus.")
    parser.add_argument("--path", required=True, help="CSV file containing text and binary label columns")
    parser.add_argument("--splits", type=int, default=5)
    parser.add_argument("--algorithm", choices=["logistic_regression", "naive_bayes"], default="logistic_regression")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    result = evaluate_csv_kfold(Path(args.path), splits=args.splits, algorithm=args.algorithm)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"{result['algorithm']} ({result['n_splits']}-fold, n={result['sample_count']}): "
            f"F1={result['mean_f1']:.4f} +/- {result['std_f1']:.4f}, Acc={result['mean_accuracy']:.4f}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
