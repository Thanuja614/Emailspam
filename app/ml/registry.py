"""Model registry, SHA-256 artifact integrity verification, and manifest persistence."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib

from app.exceptions import ModelIntegrityError


MANIFEST_FILENAME = "model_manifest.json"


@dataclass
class RegisteredModelEntry:
    algorithm_name: str
    display_name: str
    version_tag: str
    artifact_filename: str
    artifact_sha256: str
    accuracy: float
    precision_score: float
    recall_score: float
    f1_score: float
    roc_auc: float | None
    confusion_matrix: list[list[int]]
    dataset_sources: list[str]
    train_samples: int
    test_samples: int
    is_active: bool
    trained_at: str


@dataclass
class ModelManifest:
    active_algorithm: str
    updated_at: str
    models: list[RegisteredModelEntry]


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 digest of a serialized pipeline artifact."""
    hasher = hashlib.sha256()
    # Stream in 64 KB chunks to compute checksums cleanly without loading huge files into RAM.
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def save_pipeline_artifact(pipeline: Any, artifact_path: Path) -> str:
    """Serialize sklearn Pipeline via joblib and return its SHA-256 integrity hash."""
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    # Level-3 compression balances fast load latency with compact serialized size.
    joblib.dump(pipeline, artifact_path, compress=3)
    return compute_file_sha256(artifact_path)


def save_manifest(model_dir: Path, manifest: ModelManifest) -> Path:
    """Write versioned model manifest JSON safely to disk."""
    model_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = model_dir / MANIFEST_FILENAME
    payload = {
        "active_algorithm": manifest.active_algorithm,
        "updated_at": manifest.updated_at or datetime.now(timezone.utc).isoformat(),
        "models": [asdict(item) for item in manifest.models],
    }
    manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return manifest_path


def load_manifest(model_dir: Path) -> ModelManifest | None:
    """Load model_manifest.json if available, else return None."""
    manifest_path = model_dir / MANIFEST_FILENAME
    if not manifest_path.exists():
        return None
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = [RegisteredModelEntry(**entry) for entry in raw.get("models", [])]
    return ModelManifest(
        active_algorithm=str(raw.get("active_algorithm", "")),
        updated_at=str(raw.get("updated_at", "")),
        models=entries,
    )


def verify_and_load_pipeline(model_dir: Path, entry: RegisteredModelEntry) -> Any:
    """Verify SHA-256 checksum prior to joblib unpickling to prevent tampered artifact loading."""
    artifact_path = (model_dir / entry.artifact_filename).resolve()
    if not artifact_path.exists():
        raise ModelIntegrityError(f"Model artifact '{entry.artifact_filename}' is missing.")
    # Prevent manifest path traversal outside model_dir.
    if model_dir.resolve() not in artifact_path.parents:
        raise ModelIntegrityError("Invalid model artifact path detected.")

    # Pickle/joblib deserialization executes Python object graphs; refuse tampered files early.
    actual_sha = compute_file_sha256(artifact_path)
    if actual_sha != entry.artifact_sha256:
        raise ModelIntegrityError(
            f"SHA-256 integrity mismatch for '{entry.artifact_filename}' (expected {entry.artifact_sha256}, got {actual_sha})."
        )
    return joblib.load(artifact_path)
