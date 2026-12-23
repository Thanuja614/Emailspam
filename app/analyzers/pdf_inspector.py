"""Static non-executing PDF structural trigger and action keyword inspector."""

from __future__ import annotations

import re

from app.analyzers.models import PdfInspectionResult


_PDF_SCAN_LIMIT_BYTES = 2 * 1024 * 1024  # Bound scanning window cleanly for DoS safety
_PDF_KEYWORDS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("/JavaScript", re.compile(rb"/JavaScript\b")),
    ("/JS", re.compile(rb"/JS\b")),
    ("/OpenAction", re.compile(rb"/OpenAction\b")),
    ("/AA", re.compile(rb"/AA\b")),
    ("/Launch", re.compile(rb"/Launch\b")),
    ("/EmbeddedFile", re.compile(rb"/EmbeddedFile\b")),
    ("/SubmitForm", re.compile(rb"/SubmitForm\b")),
)
_URI_RE = re.compile(rb"/URI\b")


def inspect_pdf_keywords(payload: bytes) -> PdfInspectionResult:
    """Scan PDF structural tokens safely without rendering objects or executing scripts."""
    if not payload or not payload.lstrip()[:8].startswith(b"%PDF-"):
        return PdfInspectionResult(is_pdf=False)

    window = payload[:_PDF_SCAN_LIMIT_BYTES]
    triggered = [label for label, pat in _PDF_KEYWORDS if pat.search(window)]
    uri_count = len(_URI_RE.findall(window))
    if uri_count > 0:
        triggered.append(f"/URI({uri_count})")

    return PdfInspectionResult(
        is_pdf=True,
        has_javascript=("/JavaScript" in triggered or "/JS" in triggered),
        has_open_action=("/OpenAction" in triggered or "/AA" in triggered),
        has_launch_action=("/Launch" in triggered),
        has_embedded_file=("/EmbeddedFile" in triggered),
        uri_marker_count=uri_count,
        triggered_keywords=triggered,
    )
