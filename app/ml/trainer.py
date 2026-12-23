"""Multi-algorithm ML spam detection trainer and evaluator."""

from __future__ import annotations

import copy
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline

from app.ml.dataset_loader import PreparedDataset
from app.ml.feature_engineering import build_feature_union
from app.ml.registry import (
    ModelManifest,
    RegisteredModelEntry,
    save_manifest,
    save_pipeline_artifact,
)


logger = logging.getLogger("espd.ml.trainer")


@dataclass(frozen=True)
class CandidateAlgorithm:
    name: str
    display_name: str
    estimator_factory: Any


def _candidate_algorithms() -> list[CandidateAlgorithm]:
    return [
        CandidateAlgorithm(
            name="naive_bayes",
            display_name="Multinomial Naive Bayes (TF-IDF + Lexical)",
            estimator_factory=lambda: MultinomialNB(alpha=0.2),
        ),
        CandidateAlgorithm(
            name="logistic_regression",
            display_name="Logistic Regression (Balanced L2)",
            # alpha=0.5 replaces deprecated C=2.0 in scikit-learn 1.10+ cleanly.
            estimator_factory=lambda: LogisticRegression(
                max_iter=1000,
                alpha=0.5,
                class_weight="balanced",
                random_state=42,
            ),
        ),
        CandidateAlgorithm(
            name="random_forest",
            display_name="Random Forest Classifier (120 Trees)",
            estimator_factory=lambda: RandomForestClassifier(
                n_estimators=120,
                max_depth=28,
                min_samples_leaf=2,
                class_weight="balanced_subsample",
                n_jobs=1,
                random_state=42,
            ),
        ),
    ]


def evaluate_binary_predictions(
    y_true: list[int],
    y_pred: list[int],
    y_prob: list[float] | None,
) -> dict[str, Any]:
    """Compute real evaluation metrics strictly on unseen holdout test labels."""
    acc = round(float(accuracy_score(y_true, y_pred)), 4)
    prec = round(float(precision_score(y_true, y_pred, zero_division=0)), 4)
    rec = round(float(recall_score(y_true, y_pred, zero_division=0)), 4)
    f1 = round(float(f1_score(y_true, y_pred, zero_division=0)), 4)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist()

    roc_auc: float | None = None
    if y_prob is not None and len(set(y_true)) == 2:
        roc_auc = round(float(roc_auc_score(y_true, y_prob)), 4)

    return {
        "accuracy": acc,
        "precision_score": prec,
        "recall_score": rec,
        "f1_score": f1,
        "roc_auc": roc_auc,
        "confusion_matrix": cm,
    }


def train_and_evaluate_all(
    dataset: PreparedDataset,
    model_dir: Path,
    *,
    max_features: int = 20_000,
    min_df: int = 2,
    version_tag: str = "v1.0.0",
) -> ModelManifest:
    """Train NB, Logistic Regression, and Random Forest on identical splits and serialize artifacts.

    Fits the FeatureUnion strictly ONCE on X_train (zero test leakage) and reuses the
    transformed sparse matrices across candidate classifiers before packaging each model
    inside a standalone scikit-learn Pipeline for single-call inference.
    """
    entries: list[RegisteredModelEntry] = []
    trained_timestamp = datetime.now(timezone.utc).isoformat()

    logger.info("Fitting leakage-free TF-IDF + Lexical FeatureUnion on %d training samples...", len(dataset.X_train))
    feature_union = build_feature_union(max_features=max_features, min_df=min_df)
    X_train_vec = feature_union.fit_transform(dataset.X_train, dataset.y_train)
    X_test_vec = feature_union.transform(dataset.X_test)
    logger.info("Feature matrix ready: train=%s, test=%s", X_train_vec.shape, X_test_vec.shape)

    for candidate in _candidate_algorithms():
        logger.info("Training %s...", candidate.display_name)
        clf = candidate.estimator_factory()
        clf.fit(X_train_vec, dataset.y_train)

        y_pred = clf.predict(X_test_vec).tolist()
        if hasattr(clf, "predict_proba"):
            y_prob = clf.predict_proba(X_test_vec)[:, 1].tolist()
        else:
            y_prob = None

        metrics = evaluate_binary_predictions(dataset.y_test, y_pred, y_prob)
        standalone_pipeline = Pipeline(
            steps=[
                ("features", copy.deepcopy(feature_union)),
                ("classifier", clf),
            ]
        )
        artifact_filename = f"spam_{candidate.name}.joblib"
        artifact_sha = save_pipeline_artifact(standalone_pipeline, model_dir / artifact_filename)

        entries.append(
            RegisteredModelEntry(
                algorithm_name=candidate.name,
                display_name=candidate.display_name,
                version_tag=version_tag,
                artifact_filename=artifact_filename,
                artifact_sha256=artifact_sha,
                accuracy=metrics["accuracy"],
                precision_score=metrics["precision_score"],
                recall_score=metrics["recall_score"],
                f1_score=metrics["f1_score"],
                roc_auc=metrics["roc_auc"],
                confusion_matrix=metrics["confusion_matrix"],
                dataset_sources=dataset.dataset_sources,
                train_samples=len(dataset.X_train),
                test_samples=len(dataset.X_test),
                is_active=False,
                trained_at=trained_timestamp,
            )
        )
        logger.info(
            "Evaluated %s -> Acc=%.4f Prec=%.4f Rec=%.4f F1=%.4f ROC-AUC=%s",
            candidate.name,
            metrics["accuracy"],
            metrics["precision_score"],
            metrics["recall_score"],
            metrics["f1_score"],
            metrics["roc_auc"],
        )

    # Select best performing algorithm objectively by holdout test F1-score.
    best_entry = max(entries, key=lambda item: (item.f1_score, item.roc_auc or 0.0))
    best_entry.is_active = True

    manifest = ModelManifest(
        active_algorithm=best_entry.algorithm_name,
        updated_at=trained_timestamp,
        models=entries,
    )
    save_manifest(model_dir, manifest)
    return manifest
