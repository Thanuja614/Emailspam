"""Unit tests for risk scoring thresholds, overrides, and statistical confidence vs security certainty."""

from __future__ import annotations

import pytest

from app.services.email_parser import ParsedAttachment, ParsedEmail
from app.services.phishing_detector import DetectedSignal, PhishingAssessment
from app.services.risk_scorer import (
    RISK_HIGH,
    RISK_SAFE,
    RISK_SUSPICIOUS,
    RiskScoringEngine,
    SpamInferenceResult,
)
from app.services.url_analyzer import UrlAnalysisItem, UrlAssessmentResult


pytestmark = pytest.mark.unit


def _base_parsed(**overrides) -> ParsedEmail:
    defaults = dict(
        source_type="eml_upload",
        source_filename="msg.eml",
        content_sha256="a" * 64,
        sender_name="Sender",
        sender_email="sender@example.org",
        sender_domain="example.org",
        reply_to_email="",
        return_path_email="",
        subject="Weekly Update",
        date_header="",
        message_id="",
        auth_spf="pass",
        auth_dkim="pass",
        auth_dmarc="pass",
        received_hops=1,
        plain_body="Normal project update text.",
        html_body="",
        combined_body_text="Normal project update text.",
        body_excerpt="Normal project update text.",
        attachments=[],
        parse_warnings=[],
    )
    defaults.update(overrides)
    return ParsedEmail(**defaults)


def test_safe_email_scoring_and_high_certainty() -> None:
    scorer = RiskScoringEngine()
    assessment = scorer.score(
        parsed=_base_parsed(),
        ml_result=SpamInferenceResult("legitimate", 0.05, 95.0, "logistic_regression", 1, True),
        phishing=PhishingAssessment(0.0, 0.0, []),
        url_result=UrlAssessmentResult([], 0.0),
    )
    assert assessment.risk_level == RISK_SAFE
    assert assessment.composite_risk_score < 30.0
    assert "High Security Certainty" in assessment.security_certainty


def test_ml_legitimate_overridden_by_malicious_url_and_executable_attachment() -> None:
    scorer = RiskScoringEngine()
    parsed = _base_parsed(
        auth_dmarc="fail",
        attachments=[
            ParsedAttachment(
                filename="invoice.pdf.exe",
                content_type="application/octet-stream",
                size_bytes=2048,
                sha256_digest="b" * 64,
                shannon_entropy=7.4,
                has_double_extension=True,
                is_executable_risk=True,
                risk_score=95.0,
                risk_reason="Double extension executable",
            )
        ],
    )
    ml_says_clean = SpamInferenceResult("legitimate", 0.12, 88.0, "logistic_regression", 1, True)
    phishing = PhishingAssessment(
        phishing_score=35.0,
        sender_risk_score=28.0,
        signals=[
            DetectedSignal(
                category="header_auth_failure",
                severity="critical",
                indicator_name="dmarc_failed",
                matched_excerpt="DMARC=fail",
                weight=28.0,
                explanation="DMARC check failed.",
            )
        ],
    )
    urls = UrlAssessmentResult(
        urls=[
            UrlAnalysisItem(
                raw_url="http://198.51.100.1/login",
                defanged_url="hxxp://198[.]51[.]100[.]1/login",
                domain="198.51.100.1",
                registered_domain="198.51.100.1",
                scheme="http",
                is_ip_literal=True,
                is_shortener=False,
                is_punycode=False,
                has_anchor_mismatch=True,
                spoof_target_brand=None,
                risk_score=85.0,
                reasons=["Anchor mismatch and IP literal"],
            )
        ],
        aggregate_url_risk=85.0,
    )

    assessment = scorer.score(parsed=parsed, ml_result=ml_says_clean, phishing=phishing, url_result=urls)
    assert assessment.risk_level == RISK_HIGH
    assert assessment.composite_risk_score >= 75.0
    assert "Corroborated Override" in assessment.security_certainty
    assert "88.0%" in assessment.certainty_note


def test_pasted_snippet_flags_limited_header_context_and_medium_risk() -> None:
    scorer = RiskScoringEngine()
    parsed = _base_parsed(
        source_type="pasted_text",
        source_filename=None,
        auth_spf="absent",
        auth_dkim="absent",
        auth_dmarc="absent",
    )
    ml_spam = SpamInferenceResult("spam", 0.86, 86.0, "logistic_regression", 1, True)
    phishing = PhishingAssessment(25.0, 0.0, [])
    urls = UrlAssessmentResult([], 25.0)
    assessment = scorer.score(parsed=parsed, ml_result=ml_spam, phishing=phishing, url_result=urls)
    assert assessment.risk_level in {RISK_SUSPICIOUS, RISK_HIGH}
    assert "Limited Header Context" in assessment.security_certainty
