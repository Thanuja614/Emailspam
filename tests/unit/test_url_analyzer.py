"""Unit tests for static URL extraction, homographs, typosquatting, mismatches, and defanging."""

from __future__ import annotations

import pytest

from app.services.url_analyzer import UrlAnalyzerService


pytestmark = pytest.mark.unit


def test_detects_anchor_mismatch_ip_literal_punycode_and_shortener() -> None:
    analyzer = UrlAnalyzerService()
    html = """
    <html><body>
      <p>Verify: <a href="http://198.51.100.77:8080/login">https://paypal.com/signin</a></p>
      <p>Backup: <a href="https://xn--pple-43d.example/auth?redirect=http://evil.example">Apple Portal</a></p>
      <p>Promo: <a href="https://bit.ly/3x99demo">Short link</a></p>
    </body></html>
    """
    result = analyzer.analyze_email_urls("", html)
    assert len(result.urls) == 3
    assert result.aggregate_url_risk >= 70.0

    ip_item = next(u for u in result.urls if u.is_ip_literal)
    assert ip_item.has_anchor_mismatch is True
    assert ip_item.defanged_url.startswith("hxxp://")
    assert "[.]" in ip_item.defanged_url

    puny_item = next(u for u in result.urls if u.is_punycode)
    assert puny_item.risk_score >= 45.0

    short_item = next(u for u in result.urls if u.is_shortener)
    assert short_item.risk_score >= 30.0


def test_brand_typosquatting_vs_legitimate_domain() -> None:
    analyzer = UrlAnalyzerService()
    malicious = analyzer.analyze_email_urls(
        "Update credentials at https://paypa1.com/verify and https://micros0ft-auth-check.top/signin",
        "",
    )
    assert all(u.spoof_target_brand is not None for u in malicious.urls)
    assert malicious.aggregate_url_risk >= 70.0

    legit = analyzer.analyze_email_urls(
        "Read official docs at https://learn.microsoft.com/en-us/python and https://portal.example.org/docs",
        "",
    )
    assert all(u.spoof_target_brand is None for u in legit.urls)
    assert legit.aggregate_url_risk < 20.0


def test_userinfo_at_trick_and_url_cap() -> None:
    analyzer = UrlAnalyzerService(max_urls=5)
    at_res = analyzer.analyze_email_urls("Click https://paypal.com@evil.example/steal", "")
    assert len(at_res.urls) == 1
    assert at_res.urls[0].risk_score >= 50.0

    flood = " ".join(f"https://link{i}.example.com/p" for i in range(12))
    capped = analyzer.analyze_email_urls(flood, "")
    assert len(capped.urls) == 5
    assert capped.truncated_count == 7
