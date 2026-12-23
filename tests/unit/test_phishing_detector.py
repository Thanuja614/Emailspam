"""Unit tests for phishing cues, BEC fraud, brand impersonation, and header inconsistencies."""

from __future__ import annotations

import pytest

from app.services.email_parser import EmailParserService
from app.services.phishing_detector import PhishingDetectorService


pytestmark = pytest.mark.unit


def test_phishing_detector_catches_spoofing_bec_and_html_traps() -> None:
    parser = EmailParserService()
    detector = PhishingDetectorService()

    raw = (
        'From: "Microsoft Support" <alerts@rogue-verify.example>\n'
        "Reply-To: dropbox@external-collect.example\n"
        "Return-Path: <bounce@another-domain.example>\n"
        "Subject: URGENT: Account Will Be Suspended Within 24 Hours\n"
        "Authentication-Results: mx.corp.example; spf=fail; dmarc=fail\n"
        "Content-Type: text/html; charset=utf-8\n\n"
        "<html><body>"
        "<p>Unusual sign-in activity detected. Verify your password and one-time MFA code or send urgent invoice payment.</p>"
        "<form action='http://evil.example/collect'><input type='password' name='pw'></form>"
        "<span style='display:none'>benign padding</span>"
        "</body></html>"
    )
    parsed = parser.parse_raw_text(raw)
    assessment = detector.evaluate(parsed)

    assert assessment.phishing_score >= 75.0
    assert assessment.sender_risk_score >= 60.0
    names = {s.indicator_name for s in assessment.signals}
    assert "display_name_brand_spoof" in names
    assert "reply_to_domain_mismatch" in names
    assert "dmarc_failed" in names
    assert "password_or_mfa_request" in names
    assert "embedded_html_form" in names
    assert "inline_password_input" in names
    assert "hidden_html_content" in names


def test_legitimate_email_does_not_trigger_false_positives() -> None:
    parser = EmailParserService()
    detector = PhishingDetectorService()

    raw = (
        "From: Engineering Weekly <digest@news.example.org>\n"
        "Reply-To: digest@news.example.org\n"
        "Subject: Weekly Architecture Briefing\n"
        "Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass\n\n"
        "Hi team, please find the SQLAlchemy notes and upcoming Thursday meeting link."
    )
    parsed = parser.parse_raw_text(raw)
    assessment = detector.evaluate(parsed)
    assert assessment.phishing_score == 0.0
    assert assessment.sender_risk_score == 0.0
    assert assessment.signals == []
