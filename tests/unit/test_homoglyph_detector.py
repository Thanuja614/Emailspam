"""Unit tests for mixed-script Unicode confusable and IDN punycode detection."""

from __future__ import annotations

import pytest

from app.forensics.homoglyph_detector import (
    decode_idna_hostname,
    inspect_domain_homoglyphs,
    to_latin_skeleton,
)


pytestmark = pytest.mark.unit


def test_cyrillic_punycode_homograph_and_leet_skeleton() -> None:
    """Decode xn-- punycode label and flag Cyrillic mixed-script brand spoofing."""
    puny_host = "payp\u0430l".encode("idna").decode("ascii") + ".com"
    decoded, is_puny = decode_idna_hostname(puny_host)
    assert is_puny is True
    assert decoded == "payp\u0430l.com"

    finding = inspect_domain_homoglyphs(puny_host)
    assert finding is not None
    assert finding.matched_brand == "paypal"
    assert finding.severity == "critical"
    assert "CYRILLIC" in finding.mixed_scripts
    assert "LATIN" in finding.mixed_scripts

    assert to_latin_skeleton("micros0ft-suppo1t.example") == "microsoft-suppolt.example"
    leet_finding = inspect_domain_homoglyphs("micros0ft-alerts.example")
    assert leet_finding is not None
    assert leet_finding.matched_brand == "microsoft"


def test_legitimate_brand_and_benign_domains_produce_no_false_positive() -> None:
    """Official domains and ordinary ASCII hostnames must not trigger homoglyph alerts."""
    assert inspect_domain_homoglyphs("accounts.google.com") is None
    assert inspect_domain_homoglyphs("mail.example.org") is None
    assert inspect_domain_homoglyphs("") is None
