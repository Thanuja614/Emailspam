"""Train, evaluate, compare, serialize, and register ML spam classifiers in SQLite/PostgreSQL."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import update

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.config import get_settings  # noqa: E402
from app.database import get_session_factory, init_db  # noqa: E402
from app.logging_config import configure_logging  # noqa: E402
from app.ml.dataset_loader import load_local_training_dataset  # noqa: E402
from app.ml.trainer import train_and_evaluate_all  # noqa: E402
from app.models.ml_model import ModelRegistryRecord  # noqa: E402


def sync_manifest_to_database(manifest) -> None:
    """Persist trained model metrics and active selection into the model_registry table."""
    init_db()
    session_factory = get_session_factory()
    with session_factory() as db:
        db.execute(update(ModelRegistryRecord).values(is_active=False))
        for item in manifest.models:
            record = ModelRegistryRecord(
                algorithm_name=item.algorithm_name,
                display_name=item.display_name,
                version_tag=item.version_tag,
                artifact_path=item.artifact_filename,
                artifact_sha256=item.artifact_sha256,
                accuracy=item.accuracy,
                precision_score=item.precision_score,
                recall_score=item.recall_score,
                f1_score=item.f1_score,
                roc_auc=item.roc_auc,
                confusion_matrix_json=json.dumps(item.confusion_matrix),
                dataset_sources_json=json.dumps(item.dataset_sources),
                train_samples=item.train_samples,
                test_samples=item.test_samples,
                is_active=item.is_active,
                trained_at=datetime.fromisoformat(item.trained_at.replace("Z", "+00:00"))
                if item.trained_at
                else datetime.now(timezone.utc),
            )
            db.add(record)
        db.commit()


def main() -> int:
    configure_logging()
    settings = get_settings()
    dataset = load_local_training_dataset(settings.data_dir_path)

    print(
        f"Prepared dataset: raw={dataset.total_raw_rows}, clean={dataset.total_clean_rows}, "
        f"dups_removed={dataset.duplicates_removed}, train={len(dataset.X_train)}, test={len(dataset.X_test)}"
    )
    print(f"Sources: {', '.join(dataset.dataset_sources)}")

    manifest = train_and_evaluate_all(dataset, settings.model_dir_path)
    sync_manifest_to_database(manifest)

    print("\nHoldout Evaluation Comparison:")
    print("-" * 86)
    print(f"{'Algorithm':<24} {'Acc':>8} {'Prec':>8} {'Rec':>8} {'F1':>8} {'ROC-AUC':>9} {'Active':>8}")
    print("-" * 86)
    for m in manifest.models:
        roc_str = f"{m.roc_auc:.4f}" if m.roc_auc is not None else "N/A"
        print(
            f"{m.algorithm_name:<24} {m.accuracy:>8.4f} {m.precision_score:>8.4f} "
            f"{m.recall_score:>8.4f} {m.f1_score:>8.4f} {roc_str:>9} {str(m.is_active):>8}"
        )
    print("-" * 86)
    print(f"Active model: {manifest.active_algorithm} (manifest saved in {settings.model_dir_path})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
