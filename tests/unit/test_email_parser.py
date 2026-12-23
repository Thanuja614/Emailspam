"""Unit tests for RFC 5322 email parsing, auth header extraction, and attachment metadata."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.exceptions import UploadSecurityError
from app.services.email_parser import EmailParserService, compute_shannon_entropy


pytestmark = pytest.mark.unit
SAMPLES_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "samples"


def test_parse_sample_eml_fixtures() -> None:
    parser = EmailParserService()
    legit = parser.parse_eml_bytes((SAMPLES_DIR / "legit_newsletter.eml").read_bytes(), "legit_newsletter.eml")
    assert legit.source_type == "eml_upload"
    assert legit.sender_domain == "news.example.org"
    assert legit.auth_spf == "pass"
    assert legit.auth_dkim == "pass"
    assert legit.auth_dmarc == "pass"
    assert "SQLAlchemy 2.0" in legit.combined_body_text

    phish = parser.parse_eml_bytes(
        (SAMPLES_DIR / "phishing_credential_trap.eml").read_bytes(),
        "phishing_credential_trap.eml",
    )
    assert phish.auth_spf == "fail"
    assert phish.auth_dmarc == "fail"
    assert phish.received_hops == 2
    assert len(phish.attachments) == 1
    att = phish.attachments[0]
    assert att.filename == "Security_Verification_Form.pdf.exe"
    assert att.has_double_extension is True
    assert att.is_executable_risk is True
    assert att.risk_score >= 70.0
    assert len(att.sha256_digest) == 64


def test_parse_raw_headerless_vs_full_header_text() -> None:
    parser = EmailParserService()
    headerless = parser.parse_raw_text(
        "Hello team, please verify your quarterly meeting schedule.",
        subject_override="Meeting Schedule",
        sender_override="colleague@example.org",
    )
    assert headerless.source_type == "pasted_text"
    assert headerless.subject == "Meeting Schedule"
    assert headerless.sender_email == "colleague@example.org"
    assert headerless.auth_dmarc == "absent"

    full_headers = parser.parse_raw_text(
        "From: =?UTF-8?B?U2VjdXJpdHkgQWxlcnQ=?= <alert@example.net>\n"
        "Reply-To: dropbox@other.example\n"
        "Subject: Encoded Header Test\n"
        "Authentication-Results: mx.example; spf=softfail; dmarc=fail\n\n"
        "Body message text here."
    )
    assert full_headers.sender_name == "Security Alert"
    assert full_headers.sender_email == "alert@example.net"
    assert full_headers.reply_to_email == "dropbox@other.example"
    assert full_headers.auth_spf == "softfail"
    assert full_headers.auth_dmarc == "fail"


def test_mime_part_limit_guards_against_mime_bomb() -> None:
    parser = EmailParserService(max_mime_parts=5)
    parts = "\n".join(
        f"--B\nContent-Type: text/plain\n\nPart {i}" for i in range(8)
    )
    raw = (
        "From: a@example.com\n"
        "Subject: Bomb\n"
        'MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="B"\n\n'
        f"{parts}\n--B--\n"
    ).encode("utf-8")
    with pytest.raises(UploadSecurityError):
        parser.parse_eml_bytes(raw, "bomb.eml")


def test_shannon_entropy_bounds() -> None:
    assert compute_shannon_entropy(b"") == 0.0
    assert compute_shannon_entropy(b"AAAAAAAAAAAAAAAAAAAA") == 0.0
    assert compute_shannon_entropy(bytes(range(256))) == 8.0


def test_chronological_received_hop_parsing_and_private_ip_flag() -> None:
    parser = EmailParserService()
    headers = (
        'From: "Support" <help@spoof.example>\n'
        "Reply-To: collector@other.example\n"
        "Return-Path: <bounce@relay.example>\n"
        "Authentication-Results: mx.corp.example; spf=fail; dkim=pass; dmarc=fail\n"
        "Received: from edge.relay.example (198.51.100.25) by mx.corp.example with ESMTPS; Wed, 23 Dec 2026 08:00:00 +0000\n"
        "Received: from internal.pc (127.0.0.1) by edge.relay.example with SMTP; Wed, 23 Dec 2026 07:59:50 +0000\n"
    )
    res = parser.inspect_headers_only(headers)
    assert res.reply_to_mismatch is True
    assert res.return_path_mismatch is True
    assert res.auth_spf == "fail"
    assert res.auth_dkim == "pass"
    assert res.auth_dmarc == "fail"
    assert len(res.hops) == 2
    # Hop 1 must be the origin hop (reversed from header order).
    assert res.hops[0].hop_index == 1
    assert res.hops[0].from_host == "internal.pc"
    assert res.hops[0].is_private_or_loopback is True
    assert res.hops[1].hop_index == 2
    assert res.hops[1].from_host == "edge.relay.example"
    assert res.hops[1].is_private_or_loopback is False
