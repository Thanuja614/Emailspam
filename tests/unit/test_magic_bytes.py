"""Unit tests for static magic-byte spoofing and MIME mismatch detection."""

from __future__ import annotations

import pytest

from app.analyzers.magic_bytes import inspect_magic_bytes


pytestmark = pytest.mark.unit


def test_detects_disguised_pe_and_html_masquerading_as_pdf() -> None:
    """Catch PE executables and HTML droppers masquerading behind benign document extensions."""
    pe_disguised = inspect_magic_bytes("invoice_march.pdf", b"MZ\x90\x00\x03\x00\x00\x00payload")
    assert pe_disguised.detected_format == "pe_executable"
    assert pe_disguised.is_executable_signature is True
    assert pe_disguised.is_mismatch is True

    html_disguised = inspect_magic_bytes("receipt.png", b"  <html><script>alert(1)</script></html>")
    assert html_disguised.detected_format == "html_or_script_markup"
    assert html_disguised.is_mismatch is True


def test_matching_pdf_and_png_signatures_do_not_flag_mismatch() -> None:
    """Benign matching file signatures report no extension spoofing mismatch."""
    pdf = inspect_magic_bytes("report.pdf", b"%PDF-1.7\n...")
    assert pdf.detected_format == "pdf_document"
    assert pdf.is_executable_signature is False
    assert pdf.is_mismatch is False

    png = inspect_magic_bytes("logo.png", b"\x89PNG\r\n\x1a\nIHDR")
    assert png.detected_format == "png_image"
    assert png.is_mismatch is False
