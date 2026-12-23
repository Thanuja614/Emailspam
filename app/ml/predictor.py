"""Thread-safe spam inference engine with integrity-checked reloading and sparse token attribution."""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any

import numpy as np

from app.config import get_settings
from app.ml.registry import (
    ModelManifest,
    RegisteredModelEntry,
    load_manifest,
    verify_and_load_pipeline,
)
from app.services.risk_scorer import SpamInferenceResult


logger = logging.getLogger("espd.ml.predictor")


class SpamPredictor:
    """Thread-safe inference wrapper caching the active Scikit-learn pipeline in memory."""

    def __init__(self, model_dir: Path | None = None, preferred_algorithm: str | None = None) -> None:
        cfg = get_settings()
        self.model_dir = model_dir or cfg.model_dir_path
        self.preferred_algorithm = preferred_algorithm or cfg.ACTIVE_SPAM_MODEL
        self._lock = threading.RLock()
        self._manifest: ModelManifest | None = None
        self._active_entry: RegisteredModelEntry | None = None
        self._pipeline: Any | None = None

    def load_or_reload(self, algorithm_name: str | None = None) -> bool:
        """Load manifest and integrity-checked active pipeline; returns True if loaded."""
        with self._lock:
            manifest = load_manifest(self.model_dir)
            if manifest is None or not manifest.models:
                self._manifest = None
                self._active_entry = None
                self._pipeline = None
                logger.warning("No trained ML manifest found in %s; running in heuristic-only mode.", self.model_dir)
                return False

            target_algo = algorithm_name or manifest.active_algorithm or self.preferred_algorithm
            selected = next((m for m in manifest.models if m.algorithm_name == target_algo), None)
            if selected is None:
                selected = next((m for m in manifest.models if m.is_active), manifest.models[0])

            pipeline = verify_and_load_pipeline(self.model_dir, selected)
            self._manifest = manifest
            self._active_entry = selected
            self._pipeline = pipeline
            logger.info("Loaded verified ML pipeline '%s' (%s).", selected.algorithm_name, selected.version_tag)
            return True

    @property
    def is_loaded(self) -> bool:
        with self._lock:
            return self._pipeline is not None and self._active_entry is not None

    @property
    def active_algorithm_name(self) -> str:
        with self._lock:
            return self._active_entry.algorithm_name if self._active_entry else "untrained"

    @property
    def manifest(self) -> ModelManifest | None:
        with self._lock:
            return self._manifest

    def predict(self, subject: str, body_text: str, model_version_id: int | None = None) -> SpamInferenceResult:
        """Run spam inference and extract top contributing TF-IDF tokens cleanly."""
        with self._lock:
            if self._pipeline is None or self._active_entry is None:
                self.load_or_reload()
            if self._pipeline is None or self._active_entry is None:
                # Never fabricate predictions when no model artifact is trained.
                return SpamInferenceResult(
                    prediction_label="untrained",
                    spam_probability=0.0,
                    model_confidence=0.0,
                    model_name="untrained",
                    model_version_id=None,
                    model_loaded=False,
                    top_tokens=[],
                )

            pipeline = self._pipeline
            entry = self._active_entry

        combined = f"{subject}\n{body_text}".strip()
        if not combined:
            return SpamInferenceResult(
                prediction_label="legitimate",
                spam_probability=0.0,
                model_confidence=50.0,
                model_name=entry.algorithm_name,
                model_version_id=model_version_id,
                model_loaded=True,
                top_tokens=[],
            )

        probs = pipeline.predict_proba([combined])[0]
        spam_prob = float(probs[1])
        pred_label = "spam" if spam_prob >= 0.5 else "legitimate"
        # Statistical confidence measures distance from 0.5 decision boundary (50%..100%).
        confidence_pct = round(max(spam_prob, 1.0 - spam_prob) * 100.0, 1)
        top_tokens = self._extract_top_tokens(pipeline, combined)

        return SpamInferenceResult(
            prediction_label=pred_label,
            spam_probability=round(spam_prob, 4),
            model_confidence=confidence_pct,
            model_name=entry.algorithm_name,
            model_version_id=model_version_id,
            model_loaded=True,
            top_tokens=top_tokens,
        )

    @staticmethod
    def _extract_top_tokens(pipeline: Any, text: str, top_k: int = 8) -> list[dict[str, object]]:
        """Explain prediction using sparse TF-IDF indices without dense full-vocab allocation."""
        try:
            features_step = pipeline.named_steps.get("features")
            classifier = pipeline.named_steps.get("classifier")
            if features_step is None or classifier is None:
                return []

            tfidf_pipe = features_step.named_transformers.get("tfidf_branch")
            if tfidf_pipe is None:
                return []

            vectorizer = tfidf_pipe.named_steps.get("tfidf")
            if vectorizer is None:
                return []

            tfidf_matrix = tfidf_pipe.transform([text])
            if tfidf_matrix.nnz == 0:
                return []

            feature_names = vectorizer.get_feature_names_out()
            vocab_size = len(feature_names)
            indices = tfidf_matrix.indices
            values = tfidf_matrix.data

            # Derive directional weights for linear/NB classifiers, or magnitude importance for RF.
            weights: np.ndarray | None = None
            if hasattr(classifier, "coef_"):
                weights = classifier.coef_[0][:vocab_size]
            elif hasattr(classifier, "feature_log_prob_"):
                weights = (classifier.feature_log_prob_[1] - classifier.feature_log_prob_[0])[:vocab_size]
            elif hasattr(classifier, "feature_importances_"):
                weights = classifier.feature_importances_[:vocab_size]

            if weights is None:
                return []

            scored: list[tuple[str, float]] = []
            for idx, tfidf_val in zip(indices, values):
                if idx < len(weights):
                    contrib = float(tfidf_val * weights[idx])
                    scored.append((str(feature_names[idx]), contrib))

            scored.sort(key=lambda item: abs(item[1]), reverse=True)
            return [
                {
                    "token": token,
                    "weight": round(weight, 4),
                    "direction": "spam" if weight >= 0 else "legitimate",
                }
                for token, weight in scored[:top_k]
            ]
        except Exception:
            return []


_global_predictor: SpamPredictor | None = None
_predictor_lock = threading.Lock()


def get_spam_predictor() -> SpamPredictor:
    """Return global cached SpamPredictor singleton."""
    global _global_predictor
    with _predictor_lock:
        if _global_predictor is None:
            _global_predictor = SpamPredictor()
        return _global_predictor


def reset_spam_predictor() -> None:
    """Reset singleton predictor (for tests or model-directory switches)."""
    global _global_predictor
    with _predictor_lock:
        _global_predictor = None
