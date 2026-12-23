"""Shared Pytest fixtures providing isolated temporary SQLite databases, TestClient, and ML fixtures."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.database import get_db, init_db, reset_db_globals
from app.main import create_app
from app.ml.dataset_loader import split_leakage_free
from app.ml.predictor import reset_spam_predictor
from app.ml.trainer import train_and_evaluate_all
from app.schemas.auth import UserRegisterRequest
from app.security.rate_limiter import analysis_rate_limiter, auth_rate_limiter
from app.services.auth_service import AuthService


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[dict[str, Path], None, None]:
    """Configure an isolated SQLite DB, model dir, and fresh Settings per test."""
    db_file = tmp_path / "test_espd.db"
    model_dir = tmp_path / "models"
    data_dir = tmp_path / "data"
    model_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters-001")
    monkeypatch.setenv("CSRF_SECRET_KEY", "test-csrf-secret-key-with-more-than-thirty-two-chars-002")
    monkeypatch.setenv("MODEL_DIR", str(model_dir))
    monkeypatch.setenv("DATA_DIR", str(data_dir))
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_REQUESTS", "100")
    monkeypatch.setenv("ANALYSIS_RATE_LIMIT_MAX_REQUESTS", "100")

    get_settings.cache_clear()
    reset_db_globals()
    reset_spam_predictor()
    auth_rate_limiter.reset()
    analysis_rate_limiter.reset()

    init_db()
    yield {"db_file": db_file, "model_dir": model_dir, "data_dir": data_dir}

    reset_db_globals()
    reset_spam_predictor()
    get_settings.cache_clear()


@pytest.fixture()
def trained_test_models(isolated_env: dict[str, Path]) -> Path:
    """Train genuine NB/LogReg/RF models on a compact deterministic synthetic corpus for fast tests."""
    spam_samples = [
        "CONGRATULATIONS WINNER claim your $5000 cash reward prize click http://bit.ly/win99 immediately",
        "URGENT verify your password and bank account now or access permanently suspended http://198.51.100.1/login",
        "FREE crypto airdrop double your bitcoin today limited time offer buy now act immediately",
        "You have won the international lottery send your banking details and phone number now",
        "100% free miracle supplement guaranteed income work from home earn $8000 weekly",
        "Final notice invoice overdue wire transfer urgently to updated offshore account details",
        "Your parcel delivery fee pending confirm credit card and OTP passcode at verify-parcel.top",
        "Claim free gift voucher bonus reward click promotional link expires in 2 hours",
        "Security alert unusual login attempt re-authenticate password at micros0ft-verify.example",
        "Exclusive investment opportunity guaranteed 300% crypto return connect wallet seed phrase",
        "Limited time discount luxury watches 90% off shop immediately while supplies last",
        "IRS tax refund unclaimed funds submit SSN and PIN verification form today",
        "Win instant cash jackpot bonus enter mobile number and verification code right now",
        "Urgent CEO confidential wire transfer request purchase gift cards immediately",
        "Account restriction warning update payment method within 24 hours to restore access",
    ]
    ham_samples = [
        "Hi Alex, please review the attached quarterly engineering roadmap before Thursday standup.",
        "Weekly architecture briefing covering SQLAlchemy 2.0 connection pooling and PostgreSQL indexes https://portal.example.org/engineering",
        "Reminder: team sprint retrospective starts at 10:30 AM in conference room B.",
        "Thanks for submitting your pull request on the authentication middleware refactor https://git.example.org/pr/42",
        "Could you share the meeting notes from yesterday's database migration planning session?",
        "Your monthly cloud infrastructure invoice summary is ready on the internal billing portal https://billing.example.org/summary",
        "Let us schedule a design review next Tuesday to finalize the API pagination schema.",
        "Here are the unit test coverage metrics from last night's continuous integration build.",
        "Please find the updated onboarding documentation for new backend engineers https://docs.example.org/onboarding",
        "Lunch catchup at noon sounds great, see you near the main lobby.",
        "The PostgreSQL vacuum maintenance window completed cleanly with zero downtime.",
        "Attached are the conference slides covering static email forensics and defensive NLP.",
        "Hi team, I pushed the dependency lockfile update and all 42 pytest checks passed https://ci.example.org/builds/101",
        "Confirming our project kickoff meeting agenda for Monday morning at 9 AM.",
        "Good morning, please double-check the release checklist before tagging version 1.0.",
        "Hello Alex, here is the weekly engineering digest with indexing tips and preference link https://news.example.org/preferences",
    ]
    rows = [{"text": t, "label": 1, "source": "test_fixture"} for t in spam_samples] + [
        {"text": t, "label": 0, "source": "test_fixture"} for t in ham_samples
    ]
    prepared = split_leakage_free(pd.DataFrame(rows), test_size=0.25, random_state=42)
    train_and_evaluate_all(
        prepared,
        isolated_env["model_dir"],
        max_features=1000,
        min_df=1,
    )
    return isolated_env["model_dir"]


@pytest.fixture()
def client(isolated_env: dict[str, Path], trained_test_models: Path) -> Generator[TestClient, None, None]:
    """Return a FastAPI TestClient running with lifespan against isolated SQLite and trained models."""
    app = create_app(get_settings())
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def db_session(isolated_env: dict[str, Path]):
    """Yield a direct SQLAlchemy session for integration and service-level tests."""
    gen = get_db()
    session = next(gen)
    try:
        yield session
    finally:
        try:
            next(gen)
        except StopIteration:
            pass


def create_and_login_user(
    client: TestClient,
    *,
    username: str = "analyst1",
    email: str = "analyst1@example.com",
    password: str = "StrongPass!2026",
) -> dict[str, str]:
    """Helper registering a test user via API and returning auth cookies/CSRF headers."""
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "email": email,
            "full_name": "Test Analyst",
            "password": password,
        },
    )
    assert resp.status_code == 201, resp.text
    csrf_token = resp.json()["csrf_token"]
    return {"X-CSRF-Token": csrf_token}


def promote_and_login_admin(
    client: TestClient,
    db_session,
    *,
    username: str = "secadmin",
    email: str = "secadmin@example.com",
    password: str = "AdminPass!2026",
) -> dict[str, str]:
    """Create an admin account directly via AuthService and log in via API."""
    payload = UserRegisterRequest(
        username=username,
        email=email,
        full_name="Security Admin",
        password=password,
    )
    AuthService.register_user(db_session, payload, role="admin", ip_address="127.0.0.1")
    resp = client.post(
        "/api/v1/auth/login",
        json={"identifier": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return {"X-CSRF-Token": resp.json()["csrf_token"]}
