"""Unit tests for NLP normalization, zero-width obfuscation removal, lexical stats, and phrase scanning."""

from __future__ import annotations

import pytest

from app.services.text_preprocessor import TextPreprocessor


pytestmark = pytest.mark.unit


def test_html_stripping_and_zero_width_obfuscation_cleanup() -> None:
    prep = TextPreprocessor()
    raw_html = "<html><head><style>.x{color:red}</style></head><body><script>evil()</script><p>Verify account</p></body></html>"
    plain = prep.strip_html_to_text(raw_html)
    assert "evil()" not in plain
    assert "Verify account" in plain

    obfuscated = "P\u200ba\u200by\u200bP\u200ba\u200bl verification"
    cleaned, zw_count = prep.normalize_obfuscation(obfuscated)
    assert zw_count == 5
    assert cleaned == "PayPal verification"


def test_ml_preprocessing_masks_urls_emails_and_currency() -> None:
    prep = TextPreprocessor(use_stemming=True)
    processed = prep.preprocess_for_ml(
        "Claim $5,000 now at https://evil.example/claim or reply to scammer@evil.example!",
        subject="URGENT WINNER",
    )
    assert "tok_url" in processed
    assert "tok_email" in processed
    assert "tok_money" in processed
    assert "urgent" in processed


def test_lexical_stats_and_suspicious_phrase_scanner() -> None:
    prep = TextPreprocessor()
    stats = prep.extract_lexical_stats("WIN $5,000 CASH PRIZE NOW!!! http://evil.example")
    assert stats.uppercase_ratio >= 0.45
    assert stats.exclamation_count == 3
    assert stats.currency_mention_count >= 1
    assert stats.url_token_count == 1

    empty_stats = prep.extract_lexical_stats("")
    assert empty_stats.char_count == 0
    assert empty_stats.uppercase_ratio == 0.0

    matches = prep.scan_suspicious_phrases(
        "Final Notice: Avoid Suspension",
        "Verify your password and claim your cash prize within 2 hours.",
    )
    categories = {m.category for m in matches}
    assert "urgency_manipulation" in categories
    assert "credential_harvest" in categories
    assert "financial_lure" in categories
