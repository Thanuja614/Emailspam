"""Idempotent CLI script to seed initial administrator, sample analyst, and real analyzed sample emails."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from sqlalchemy import select

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.config import get_settings  # noqa: E402
from app.database import get_session_factory, init_db  # noqa: E402
from app.models.analysis import EmailAnalysis  # noqa: E402
from app.models.user import User  # noqa: E402
from app.schemas.auth import UserRegisterRequest  # noqa: E402
from app.services.analysis_orchestrator import AnalysisOrchestrator  # noqa: E402
from app.services.auth_service import AuthService  # noqa: E402


def seed() -> None:
    settings = get_settings()
    init_db()
    session_factory = get_session_factory()

    with session_factory() as db:
        admin = db.scalar(select(User).where(User.username == settings.SEED_ADMIN_USERNAME.lower()))
        if admin is None:
            admin_payload = UserRegisterRequest(
                username=settings.SEED_ADMIN_USERNAME,
                email=settings.SEED_ADMIN_EMAIL,
                full_name="Security Administrator",
                password=os.environ.get("SEED_ADMIN_PASSWORD", settings.SEED_ADMIN_PASSWORD),
            )
            admin = AuthService.register_user(db, admin_payload, role="admin", ip_address="127.0.0.1")
            print(f"[seed] Created admin account: {admin.username}")
        else:
            print(f"[seed] Admin already present: {admin.username}")

        # Seed sample analyses by running the real .eml fixtures through the actual detection pipeline.
        samples_dir = settings.data_dir_path / "samples"
        if samples_dir.exists():
            orchestrator = AnalysisOrchestrator()
            for eml_path in sorted(samples_dir.glob("*.eml")):
                already_seeded = db.scalar(
                    select(EmailAnalysis).where(
                        EmailAnalysis.user_id == admin.id,
                        EmailAnalysis.source_filename == eml_path.name,
                    )
                )
                if already_seeded is not None:
                    print(f"[seed] Sample already analyzed: {eml_path.name}")
                    continue
                detail = orchestrator.analyze_eml_bytes(
                    db,
                    user=admin,
                    payload=eml_path.read_bytes(),
                    safe_filename=eml_path.name,
                    ip_address="127.0.0.1",
                )
                print(
                    f"[seed] Analyzed {eml_path.name} -> {detail.risk_level} "
                    f"({detail.composite_risk_score}/100, ML={detail.ml_prediction})"
                )


if __name__ == "__main__":
    seed()
