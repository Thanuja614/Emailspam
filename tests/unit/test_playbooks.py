"""Unit tests for SOC incident response playbook synthesis and YARA rule export."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.playbooks import generate_incident_playbook, generate_yara_rule
from app.schemas.analysis import (
    AttachmentIndicatorOut,
    EmailAnalysisDetailOut,
    ThreatSignalOut,
    UrlIndicatorOut,
)
from app.services.risk_scorer import RISK_HIGH, RISK_SAFE


pytestmark = pytest.mark.unit


def _sample_detail(**overrides) -> EmailAnalysisDetailOut:
    base = dict(
        analysis_uuid="12345678-1234-5678-9abc-1234567890ab",
        source_type="eml_upload",
        source_filename="trap.eml",
        sender_email="alerts@micros0ft-verify.example",
        sender_domain="micros0ft-verify.example",
        subject='Urgent "MFA" reset\\notice',
        ml_prediction="spam",
        ml_spam_probability=0.93,
        ml_confidence=93.0,
        phishing_score=72.0,
        composite_risk_score=91.5,
        risk_level=RISK_HIGH,
        security_certainty="High Security Certainty",
        processing_ms=14.2,
        created_at=datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc),
        content_sha256="ab" * 32,
        sender_name="Support",
        reply_to_email="",
        return_path_email="",
        auth_spf="fail",
        auth_dkim="fail",
        auth_dmarc="fail",
        received_hops=3,
        body_excerpt="Verify password and MFA code.",
        ml_model_name="logistic_regression",
        url_risk_score=80.0,
        sender_risk_score=55.0,
        attachment_risk_score=95.0,
        certainty_note="Multiple corroborated threats.",
        executive_summary="High risk credential trap.",
        recommendations=[],
        urls=[
            UrlIndicatorOut(
                defanged_url="hxxps://evil-login[.]example/auth",
                domain="evil-login.example",
                registered_domain="evil-login.example",
                scheme="https",
                is_ip_literal=False,
                is_shortener=False,
                is_punycode=False,
                has_anchor_mismatch=False,
                spoof_target_brand="microsoft",
                risk_score=80.0,
                reasons=["Typosquatted domain"],
            )
        ],
        attachments=[
            AttachmentIndicatorOut(
                filename="reset_form.pdf.exe",
                content_type="application/octet-stream",
                size_bytes=4096,
                sha256_digest="cd" * 32,
                shannon_entropy=7.2,
                has_double_extension=True,
                is_executable_risk=True,
                risk_score=95.0,
                risk_reason="Double extension executable",
            )
        ],
        signals=[
            ThreatSignalOut(
                category="credential_harvesting",
                severity="critical",
                indicator_name="password_or_mfa_request",
                matched_excerpt="verify password",
                weight=32.0,
                explanation="Solicits password/MFA.",
            )
        ],
    )
    base.update(overrides)
    return EmailAnalysisDetailOut(**base)


def test_high_risk_playbook_prioritizes_containment_and_credential_revocation() -> None:
    """High-risk phishing with attachments and credential lures triggers P1 Containment and Eradication."""
    pb = generate_incident_playbook(_sample_detail())
    assert pb.severity_band == "critical"
    assert pb.requires_escalation is True
    assert len(pb.steps) >= 4
    actions_text = " ".join(step.action for step in pb.steps)
    assert "Quarantine" in actions_text
    assert "EDR" in actions_text
    assert "MFA" in actions_text

    safe_pb = generate_incident_playbook(
        _sample_detail(
            risk_level=RISK_SAFE,
            composite_risk_score=4.0,
            auth_spf="pass",
            auth_dkim="pass",
            auth_dmarc="pass",
            url_risk_score=0.0,
            urls=[],
            attachments=[],
            signals=[],
        )
    )
    assert safe_pb.severity_band == "informational"
    assert safe_pb.requires_escalation is False
    assert len(safe_pb.steps) == 1


def test_yara_exporter_generates_escaped_hunting_rule() -> None:
    """YARA synthesizer escapes embedded quotes/backslashes cleanly and outputs valid sections."""
    yara = generate_yara_rule(_sample_detail())
    assert yara.startswith("rule SentinelMail_EmailThreat_12345678_123")
    assert "meta:" in yara
    assert "strings:" in yara
    assert "condition:" in yara
    assert r'\"MFA\" reset\\notice' in yara
    assert "evil-login.example" in yara
    assert "reset_form.pdf.exe" in yara
