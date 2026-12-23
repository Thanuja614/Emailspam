"""Unit tests for Sigma YAML detection rule synthesis."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.exporters.sigma_exporter import generate_sigma_yaml
from app.schemas.analysis import AttachmentIndicatorOut, EmailAnalysisDetailOut, UrlIndicatorOut
from app.services.risk_scorer import RISK_HIGH


pytestmark = pytest.mark.unit


def _make_detail() -> EmailAnalysisDetailOut:
    return EmailAnalysisDetailOut(
        analysis_uuid="abcdef01-2345-6789-abcd-ef0123456789",
        source_type="eml_upload",
        source_filename="trap.eml",
        sender_email="alerts@spoof-bank.example",
        sender_domain="spoof-bank.example",
        subject="Action required: validate account",
        ml_prediction="spam",
        ml_spam_probability=0.92,
        ml_confidence=92.0,
        phishing_score=74.0,
        composite_risk_score=89.0,
        risk_level=RISK_HIGH,
        security_certainty="High Security Certainty",
        processing_ms=11.0,
        created_at=datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc),
        content_sha256="aa" * 32,
        sender_name="Alert",
        reply_to_email="",
        return_path_email="",
        auth_spf="fail",
        auth_dkim="fail",
        auth_dmarc="fail",
        received_hops=2,
        body_excerpt="Confirm login",
        ml_model_name="logistic_regression",
        url_risk_score=70.0,
        sender_risk_score=50.0,
        attachment_risk_score=80.0,
        certainty_note="High risk.",
        executive_summary="Detected bank lure.",
        urls=[
            UrlIndicatorOut(
                defanged_url="hxxps://bad-login[.]example/auth",
                domain="bad-login.example",
                registered_domain="bad-login.example",
                scheme="https",
                is_ip_literal=False,
                is_shortener=False,
                is_punycode=False,
                has_anchor_mismatch=False,
                spoof_target_brand=None,
                risk_score=70.0,
                reasons=["Suspicious login path"],
            )
        ],
        attachments=[
            AttachmentIndicatorOut(
                filename="stmt.exe",
                content_type="application/octet-stream",
                size_bytes=512,
                sha256_digest="bb" * 32,
                shannon_entropy=6.5,
                has_double_extension=False,
                is_executable_risk=True,
                risk_score=90.0,
                risk_reason="Executable binary",
            )
        ],
    )


def test_sigma_yaml_contains_detection_blocks_and_severity() -> None:
    """Verify Sigma YAML output embeds selection_domains, selection_hashes, and high level."""
    yml = generate_sigma_yaml(_make_detail())
    assert "logsource:" in yml
    assert "category: email_gateway" in yml
    assert "selection_domains:" in yml
    assert '"bad-login.example"' in yml
    assert "selection_hashes:" in yml
    assert f'"{"bb" * 32}"' in yml
    assert "level: high" in yml
