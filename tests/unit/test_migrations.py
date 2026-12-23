"""Unit test verifying Alembic initial migration upgrade and downgrade cleanly on SQLite."""

from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from app.config import BASE_DIR, get_settings


pytestmark = pytest.mark.unit


def test_alembic_upgrade_and_downgrade(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "alembic_test.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    get_settings.cache_clear()

    alembic_cfg = Config(str(BASE_DIR / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(BASE_DIR / "alembic"))

    command.upgrade(alembic_cfg, "head")
    engine = create_engine(db_url)
    tables = set(inspect(engine).get_table_names())
    expected = {
        "users",
        "model_registry",
        "email_analyses",
        "url_indicators",
        "attachment_indicators",
        "threat_signals",
        "audit_logs",
        "contact_inquiries",
        "alembic_version",
    }
    assert expected.issubset(tables)

    command.downgrade(alembic_cfg, "base")
    tables_after = set(inspect(engine).get_table_names())
    assert "email_analyses" not in tables_after
    assert "users" not in tables_after

    engine.dispose()
    get_settings.cache_clear()
