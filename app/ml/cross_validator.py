"""Stratified k-fold cross-validation stability evaluator for spam classifiers."""

from __future__ import annotations

import statistics
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import StratifiedKFold


@dataclass(frozen=True)
class FoldEvaluationOut:
    """Holdout evaluation metrics recorded for a single cross-validation fold."""

    fold_index: int
    train_size: int
    val_size: int
    accuracy: float
    precision: float
    recall: float
    f1: float


@dataclass(frozen=True)
class CrossValidationSummary:
    """Mean and standard deviation across stratified k-fold runs."""

    n_splits: int
    sample_count: int
    mean_accuracy: float
    mean_precision: float
    mean_recall: float
    mean_f1: float
    std_f1: float
    folds: list[FoldEvaluationOut]


def run_stratified_kfold_cv(
    texts: Sequence[str],
    labels: Sequence[int],
    *,
    estimator_factory: Callable[[], object],
    n_splits: int = 5,
    random_state: int = 42,
) -> CrossValidationSummary:
    """Train and evaluate fresh estimators per fold strictly without data leakage."""
    if len(texts) != len(labels) or len(texts) < n_splits * 2:
        raise ValueError("Insufficient or mismatched samples for requested k-fold splits.")
    if n_splits < 2:
        raise ValueError("n_splits must be at least 2.")

    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
    text_list = list(texts)
    label_list = [int(y) for y in labels]
    folds: list[FoldEvaluationOut] = []

    for fold_idx, (train_idx, val_idx) in enumerate(skf.split(text_list, label_list), start=1):
        x_train = [text_list[i] for i in train_idx]
        y_train = [label_list[i] for i in train_idx]
        x_val = [text_list[i] for i in val_idx]
        y_val = [label_list[i] for i in val_idx]

        # Fresh unfitted estimator built per fold ensures vectorizer vocabulary never leaks val data.
        model = estimator_factory()
        model.fit(x_train, y_train)
        preds = model.predict(x_val)

        folds.append(
            FoldEvaluationOut(
                fold_index=fold_idx,
                train_size=len(x_train),
                val_size=len(x_val),
                accuracy=round(float(accuracy_score(y_val, preds)), 4),
                precision=round(float(precision_score(y_val, preds, zero_division=0)), 4),
                recall=round(float(recall_score(y_val, preds, zero_division=0)), 4),
                f1=round(float(f1_score(y_val, preds, zero_division=0)), 4),
            )
        )

    f1_vals = [f.f1 for f in folds]
    return CrossValidationSummary(
        n_splits=n_splits,
        sample_count=len(text_list),
        mean_accuracy=round(statistics.fmean(f.accuracy for f in folds), 4),
        mean_precision=round(statistics.fmean(f.precision for f in folds), 4),
        mean_recall=round(statistics.fmean(f.recall for f in folds), 4),
        mean_f1=round(statistics.fmean(f1_vals), 4),
        std_f1=round(statistics.pstdev(f1_vals), 4),
        folds=folds,
    )
