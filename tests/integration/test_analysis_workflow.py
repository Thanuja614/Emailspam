"""Integration tests for full email analysis workflow across .eml fixtures, ML, DB, and deletion."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from app.schemas.auth import UserRegisterRequest
from app.schemas.report import ReportFilterParams
from app.services.analysis_orchestrator import AnalysisOrchestrator
from app.services.auth_service import AuthService
from app.services.report_service import ReportService
from app.services.risk_scorer import RISK_HIGH, RISK_SAFE


pytestmark = pytest.mark.integration
SAMPLES_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "samples"


def test_end_to_end_sample_eml_orchestration_and_latency(db_session, trained_test_models: Path) -> None:
    user = AuthService.register_user(
        db_session,
        UserRegisterRequest(
            username="pipeline_user",
            email="pipe@example.com",
            full_name="Pipeline Tester",
            password="StrongPassword!2026",
        ),
    )

    orchestrator = AnalysisOrchestrator()
    orchestrator.predictor.load_or_reload()

    t0 = time.perf_counter()
    phish_detail = orchestrator.analyze_eml_bytes(
        db_session,
        user=user,
        payload=(SAMPLES_DIR / "phishing_credential_trap.eml").read_bytes(),
        safe_filename="phishing_credential_trap.eml",
    )
    elapsed = time.perf_counter() - t0
    assert elapsed < 3.0
    assert phish_detail.risk_level == RISK_HIGH
    assert phish_detail.composite_risk_score >= 70.0
    assert len(phish_detail.urls) >= 2
    assert all(u.defanged_url.startswith("hxxp") for u in phish_detail.urls)
    assert len(phish_detail.attachments) == 1
    assert phish_detail.attachments[0].is_executable_risk is True

    legit_detail = orchestrator.analyze_eml_bytes(
        db_session,
        user=user,
        payload=(SAMPLES_DIR / "legit_newsletter.eml").read_bytes(),
        safe_filename="legit_newsletter.eml",
    )
    assert legit_detail.risk_level == RISK_SAFE

    history = ReportService.list_history(db_session, user=user, filters=ReportFilterParams())
    assert history.total == 2

    csv_output = ReportService.export_csv(db_session, user=user, filters=ReportFilterParams())
    assert "phishing_credential_trap" not in csv_output or "Security" in csv_output
    assert phish_detail.analysis_uuid in csv_output

    ReportService.delete_analysis(db_session, analysis_uuid=phish_detail.analysis_uuid, user=user)
    history_after = ReportService.list_history(db_session, user=user, filters=ReportFilterParams())
    assert history_after.total == 1
