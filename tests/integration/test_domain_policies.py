"""Integration and API tests for sender domain allowlist/blocklist governance and migration 0002."""

from __future__ import annotations

from email.message import EmailMessage
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from app.config import BASE_DIR, get_settings
from app.exceptions import ESPDException
from app.services.domain_policy_service import normalize_policy_domain
from app.services.risk_scorer import RISK_HIGH
from tests.conftest import create_and_login_user, promote_and_login_admin


pytestmark = pytest.mark.integration


def test_alembic_0002_domain_policies_migration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Alembic head creates domain_policies table and downgrade removes it cleanly."""
    db_path = tmp_path / "alembic_policy_test.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    get_settings.cache_clear()

    alembic_cfg = Config(str(BASE_DIR / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(BASE_DIR / "alembic"))

    command.upgrade(alembic_cfg, "head")
    engine = create_engine(db_url)
    assert "domain_policies" in set(inspect(engine).get_table_names())

    command.downgrade(alembic_cfg, "0001_initial_schema")
    assert "domain_policies" not in set(inspect(engine).get_table_names())

    engine.dispose()
    get_settings.cache_clear()


def test_domain_normalization_and_api_validation(client, db_session) -> None:
    """Normalize valid hostnames and reject malformed domain strings with 422."""
    assert normalize_policy_domain("  @Trusted-Partner.EXAMPLE.org  ") == "trusted-partner.example.org"
    with pytest.raises(ESPDException) as exc_info:
        normalize_policy_domain("not_a_valid_domain")
    assert exc_info.value.status_code == 422

    admin_headers = promote_and_login_admin(client, db_session)
    bad_resp = client.post(
        "/api/v1/admin/domain-policies",
        headers=admin_headers,
        json={"domain": "invalid domain!!", "policy_type": "block", "notes": "bad"},
    )
    assert bad_resp.status_code == 422


def test_admin_domain_policy_crud_and_rbac(client, db_session) -> None:
    """Standard users receive 403 while admins can create, update, list, and delete policies."""
    user_headers = create_and_login_user(client)
    forbidden = client.post(
        "/api/v1/admin/domain-policies",
        headers=user_headers,
        json={"domain": "partner.example.org", "policy_type": "allow", "notes": "unauthorized"},
    )
    assert forbidden.status_code == 403

    client.post("/api/v1/auth/logout", headers=user_headers)
    admin_headers = promote_and_login_admin(client, db_session)

    created = client.post(
        "/api/v1/admin/domain-policies",
        headers=admin_headers,
        json={"domain": "@Partner.Example.ORG", "policy_type": "allow", "notes": "Verified vendor"},
    )
    assert created.status_code == 201, created.text
    created_data = created.json()
    assert created_data["domain"] == "partner.example.org"
    assert created_data["policy_type"] == "allow"

    updated = client.post(
        "/api/v1/admin/domain-policies",
        headers=admin_headers,
        json={"domain": "partner.example.org", "policy_type": "block", "notes": "Compromised tenant"},
    )
    assert updated.status_code == 201
    assert updated.json()["id"] == created_data["id"]
    assert updated.json()["policy_type"] == "block"

    listed = client.get("/api/v1/admin/domain-policies", headers=admin_headers)
    assert listed.status_code == 200
    assert any(item["domain"] == "partner.example.org" for item in listed.json())

    deleted = client.delete(f"/api/v1/admin/domain-policies/{created_data['id']}", headers=admin_headers)
    assert deleted.status_code == 200

    listed_after = client.get("/api/v1/admin/domain-policies", headers=admin_headers)
    assert listed_after.status_code == 200
    assert not any(item["id"] == created_data["id"] for item in listed_after.json())


def test_blocklist_escalates_benign_email_to_high_risk(client, db_session) -> None:
    """Blocklisted sender domain forces High Risk / Potential Phishing even on benign prose."""
    admin_headers = promote_and_login_admin(client, db_session)
    policy_resp = client.post(
        "/api/v1/admin/domain-policies",
        headers=admin_headers,
        json={"domain": "rogue-sender.example", "policy_type": "block", "notes": "Confirmed impersonation host"},
    )
    assert policy_resp.status_code == 201

    benign_email = (
        "From: updates@rogue-sender.example\n"
        "Subject: Weekly sprint meeting agenda\n\n"
        "Hi Alex, please review the quarterly engineering roadmap before Thursday standup."
    )
    analysis_resp = client.post(
        "/api/v1/analysis/text",
        headers=admin_headers,
        json={"raw_email": benign_email},
    )
    assert analysis_resp.status_code == 201, analysis_resp.text
    detail = analysis_resp.json()
    assert detail["risk_level"] == RISK_HIGH
    assert detail["composite_risk_score"] >= 88.0
    assert any(sig["category"] == "domain_policy" for sig in detail["signals"])


def test_allowlist_reduces_benign_score_without_overriding_executable_attachment(client, db_session) -> None:
    """Allowlisted domain lowers benign score, yet .exe attachment override still enforces High Risk."""
    admin_headers = promote_and_login_admin(client, db_session)

    benign_email = (
        "From: engineering@trusted-org.example\n"
        "Subject: Weekly engineering roadmap summary\n\n"
        "Hi team, please review our weekly architecture briefing and sprint schedule."
    )
    baseline_resp = client.post(
        "/api/v1/analysis/text",
        headers=admin_headers,
        json={"raw_email": benign_email},
    )
    assert baseline_resp.status_code == 201
    baseline_score = baseline_resp.json()["composite_risk_score"]

    allow_resp = client.post(
        "/api/v1/admin/domain-policies",
        headers=admin_headers,
        json={"domain": "trusted-org.example", "policy_type": "allow", "notes": "Internal verified domain"},
    )
    assert allow_resp.status_code == 201

    allowed_resp = client.post(
        "/api/v1/analysis/text",
        headers=admin_headers,
        json={"raw_email": benign_email},
    )
    assert allowed_resp.status_code == 201
    allowed_detail = allowed_resp.json()
    assert allowed_detail["composite_risk_score"] <= baseline_score
    assert any(sig["category"] == "domain_policy" for sig in allowed_detail["signals"])

    msg = EmailMessage()
    msg["From"] = "engineering@trusted-org.example"
    msg["To"] = "analyst1@example.com"
    msg["Subject"] = "Updated tool binary"
    msg.set_content("Hi Alex, please check the attached file when you have a moment.")
    msg.add_attachment(
        b"MZ\x90\x00\x03\x00\x00\x00executable-payload-test",
        maintype="application",
        subtype="octet-stream",
        filename="patch_updater.exe",
    )

    eml_resp = client.post(
        "/api/v1/analysis/eml",
        headers=admin_headers,
        files={"file": ("trusted_exec.eml", msg.as_bytes(), "message/rfc822")},
    )
    assert eml_resp.status_code == 201, eml_resp.text
    eml_detail = eml_resp.json()
    assert eml_detail["risk_level"] == RISK_HIGH
    assert eml_detail["composite_risk_score"] >= 78.0
