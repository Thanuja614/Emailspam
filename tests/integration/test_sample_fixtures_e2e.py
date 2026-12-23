"""End-to-end integration tests exercising advanced BEC and HTML smuggling .eml fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.analyzers.pdf_inspector import inspect_pdf_keywords
from app.forensics.smuggling_detector import scan_html_smuggling
from app.intelligence.bec_profiler import profile_bec_indicators
from app.intelligence.obfuscated_uri import inspect_obfuscated_uri
from app.services.email_parser import EmailParserService
from tests.conftest import create_and_login_user


pytestmark = pytest.mark.integration
FIXTURES_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "fixtures"


def test_bec_and_html_smuggling_fixtures_end_to_end(client) -> None:
    """Verify API ingestion plus forensics/intelligence engines on BEC & smuggling fixtures."""
    headers = create_and_login_user(client, username="fixture_tester", email="fixtures@example.com")
    parser = EmailParserService()

    bec_bytes = (FIXTURES_DIR / "bec_wire_fraud.eml").read_bytes()
    bec_parsed = parser.parse_eml_bytes(bec_bytes, "bec_wire_fraud.eml")
    bec_profile = profile_bec_indicators(bec_parsed.subject, bec_parsed.combined_body_text)
    assert bec_profile.bec_score >= 70.0
    assert bec_profile.contains_bank_identifier is True
    assert bec_profile.contains_secrecy_pressure is True

    bec_resp = client.post(
        "/api/v1/analysis/eml",
        headers=headers,
        files={"file": ("bec_wire_fraud.eml", bec_bytes, "message/rfc822")},
    )
    assert bec_resp.status_code == 201, bec_resp.text
    bec_data = bec_resp.json()
    assert bec_data["composite_risk_score"] >= 55.0
    assert any(sig["category"] == "header_auth_failure" for sig in bec_data["signals"])

    smug_bytes = (FIXTURES_DIR / "html_smuggling_lure.eml").read_bytes()
    smug_parsed = parser.parse_eml_bytes(smug_bytes, "html_smuggling_lure.eml")
    smuggling_hits = scan_html_smuggling(smug_parsed.html_body)
    indicators = {h.indicator for h in smuggling_hits}
    assert "blob_atob_dropper" in indicators
    assert "meta_refresh_redirect" in indicators

    obf_uri = inspect_obfuscated_uri("http://3325256705/track")
    assert obf_uri.is_obfuscated_ip is True
    assert obf_uri.resolved_dotted_ipv4 == "198.51.100.1"

    pdf_res = inspect_pdf_keywords(b"%PDF-1.7 \n/OpenAction /JavaScript /URI http://198.51.100.42/")
    assert pdf_res.has_javascript is True
    assert pdf_res.has_open_action is True
