"""Unit tests for configuration validation, .env.example parity, and DB constraints."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.dialects import postgresql

from app.config import BASE_DIR, Settings
from app.models.analysis import EmailAnalysis, UrlIndicator
from app.models.user import User
from app.security.password import hash_password


pytestmark = pytest.mark.unit


def test_env_example_covers_settings_fields() -> None:
    env_example = BASE_DIR / ".env.example"
    keys_in_example = set()
    for line in env_example.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            keys_in_example.add(stripped.split("=", 1)[0].strip())

    for field_name in Settings.model_fields:
        assert field_name in keys_in_example, f"Missing {field_name} in .env.example"


def test_production_rejects_default_or_short_secrets() -> None:
    with pytest.raises(ValueError):
        Settings(APP_ENV="production", SECRET_KEY="short", CSRF_SECRET_KEY="short")

    with pytest.raises(ValueError):
        Settings(
            APP_ENV="production",
            SECRET_KEY="replace-with-64-char-cryptographically-random-secret-key",
            CSRF_SECRET_KEY="a" * 64,
        )


def test_database_cascade_delete_and_postgresql_dialect_compile(db_session) -> None:
    user = User(
        username="dbtester",
        email="dbtester@example.com",
        full_name="DB Tester",
        password_hash=hash_password("StrongPass!2026"),
        role="user",
    )
    db_session.add(user)
    db_session.flush()

    analysis = EmailAnalysis(
        analysis_uuid="11111111-1111-1111-1111-111111111111",
        user_id=user.id,
        source_type="pasted_text",
        content_sha256="c" * 64,
        subject="DB Cascade Test",
        ml_prediction="legitimate",
        risk_level="Safe / Low Risk",
        security_certainty="Moderate",
    )
    db_session.add(analysis)
    db_session.flush()

    db_session.add(
        UrlIndicator(
            analysis_id=analysis.id,
            raw_url="https://example.org",
            defanged_url="hxxps://example[.]org",
            domain="example.org",
            registered_domain="example.org",
        )
    )
    db_session.commit()

    # Deleting parent EmailAnalysis must cascade-remove child UrlIndicator rows.
    db_session.delete(analysis)
    db_session.commit()
    assert db_session.scalars(select(UrlIndicator)).all() == []

    # Verify core query compiles cleanly for PostgreSQL dialect as well as SQLite.
    stmt = select(EmailAnalysis).where(EmailAnalysis.user_id == user.id)
    compiled = str(stmt.compile(dialect=postgresql.dialect()))
    assert "FROM email_analyses" in compiled
