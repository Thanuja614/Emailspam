"""Unit tests for static HTML smuggling and Unicode bidi filename override detection."""

from __future__ import annotations

import pytest

from app.forensics.smuggling_detector import detect_rlo_filename, scan_html_smuggling


pytestmark = pytest.mark.unit


def test_detects_blob_atob_data_uri_and_meta_refresh() -> None:
    """Flag static HTML smuggling JS droppers, embedded data URIs, and meta redirects."""
    html_trap = (
        '<html><head><meta http-equiv="refresh" content="0;url=https://bad.example"></head>'
        '<body><script>const x = new Blob([atob("TVqQ")], {type: "octet/stream"});</script>'
        '<a href="data:application/octet-stream;base64,TVqQAA==">Download</a></body></html>'
    )
    findings = scan_html_smuggling(html_trap)
    indicators = {f.indicator for f in findings}
    assert "blob_atob_dropper" in indicators
    assert "data_uri_embedded_payload" in indicators
    assert "meta_refresh_redirect" in indicators
    assert scan_html_smuggling("<p>Quarterly engineering sync notes</p>") == []


def test_detects_unicode_rlo_filename_spoofing() -> None:
    """Detect U+202E right-to-left override characters hiding executable extensions."""
    spoofed = "annual_invoice_\u202efdp.exe"
    finding = detect_rlo_filename(spoofed)
    assert finding is not None
    assert finding.indicator == "unicode_bidi_override"
    assert finding.severity == "critical"
    assert "U+202E" in finding.explanation
    assert detect_rlo_filename("quarterly_roadmap.pdf") is None
