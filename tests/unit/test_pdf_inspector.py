"""Unit tests for static PDF active-trigger keyword scanning."""

from __future__ import annotations

import pytest

from app.analyzers.pdf_inspector import inspect_pdf_keywords


pytestmark = pytest.mark.unit


def test_detects_active_pdf_triggers_and_uri_markers() -> None:
    """Detect /JavaScript, /OpenAction, /Launch, /EmbeddedFile, and /URI tokens in PDF bytes."""
    payload = b"%PDF-1.7\n1 0 obj\n<< /OpenAction 2 0 R /AA << /O 3 0 R >> /JavaScript 4 0 R /Launch 5 0 R /EmbeddedFile 6 0 R /URI (http://bad.example) >>\nendobj"
    res = inspect_pdf_keywords(payload)
    assert res.is_pdf is True
    assert res.has_javascript is True
    assert res.has_open_action is True
    assert res.has_launch_action is True
    assert res.has_embedded_file is True
    assert res.uri_marker_count == 1
    assert "/JavaScript" in res.triggered_keywords


def test_clean_pdf_and_non_pdf_bytes() -> None:
    """Benign PDF bytes trigger zero risk tokens; non-PDF bytes return is_pdf=False."""
    clean = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj"
    res = inspect_pdf_keywords(clean)
    assert res.is_pdf is True
    assert res.triggered_keywords == []
    assert inspect_pdf_keywords(b"Plain text content").is_pdf is False
