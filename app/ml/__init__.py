"""Machine learning package for spam classification training, registry, and inference."""

from app.ml.predictor import SpamPredictor, get_spam_predictor
from app.ml.registry import ModelManifest, load_manifest, verify_and_load_pipeline

__all__ = [
    "ModelManifest",
    "SpamPredictor",
    "get_spam_predictor",
    "load_manifest",
    "verify_and_load_pipeline",
]
