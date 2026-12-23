"""Shared ML inference domain dataclass preventing circular imports across ml and services layers."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class SpamInferenceResult:
    """Output produced by the trained ML pipeline (or neutral untrained fallback)."""

    prediction_label: str  # "spam" | "legitimate" | "untrained"
    spam_probability: float  # 0.0 .. 1.0
    model_confidence: float  # 0.0 .. 100.0 (statistical confidence of classifier)
    model_name: str
    model_version_id: int | None
    model_loaded: bool
    top_tokens: list[dict[str, object]] = field(default_factory=list)
