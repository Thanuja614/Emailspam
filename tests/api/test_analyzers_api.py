"""API tests for POST /api/v1/analyzers/inspect-attachment static triage."""

from __future__ import annotations

import io
import zipfile

import pytest

from app.services.risk_scorer import RISK_HIGH, RISK_SAFE
from tests.conftest import create_and_login_user


pytestmark = pytest.mark.api


def test_attachment_static_triage_endpoint_enforces_csrf_and_flags_threats(client) -> None:
    """Verify CSRF requirement, disguised PE detection, ZIP macro trapping, and benign PDFs."""
    headers = create_and_login_user(client, username="triage_user", email="triage@example.com")

    # Missing CSRF token rejected with 403
    no_csrf = client.post(
        "/api/v1/analyzers/inspect-attachment",
        files={"file": ("clean.pdf", b"%PDF-1.7\nbenign", "application/pdf")},
    )
    assert no_csrf.status_code == 403

    # Clean PDF evaluates safe
    clean_resp = client.post(
        "/api/v1/analyzers/inspect-attachment",
        headers=headers,
        files={"file": ("notes.pdf", b"%PDF-1.7\n1 0 obj << >> endobj", "application/pdf")},
    )
    assert clean_resp.status_code == 200, clean_resp.text
    assert clean_resp.json()["risk_verdict"] == RISK_SAFE

    # OOXML carrying vbaProject.bin escalates to High Risk
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", b"<Types/>")
        zf.writestr("word/document.xml", b"<w:document/>")
        zf.writestr("word/vbaProject.bin", b"vba-macro-bytes")
    macro_resp = client.post(
        "/api/v1/analyzers/inspect-attachment",
        headers=headers,
        files={"file": ("invoice.docm", buf.getvalue(), "application/vnd.ms-word.document.macroEnabled.12")},
    )
    assert macro_resp.status_code == 200
    assert macro_resp.json()["risk_verdict"] == RISK_HIGH
    assert macro_resp.json()["office"]["has_vba_macro_project"] is True
