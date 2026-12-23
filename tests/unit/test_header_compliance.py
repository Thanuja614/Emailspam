"""Unit tests for static RFC 5322 header compliance and anomaly auditing."""

from __future__ import annotations

import pytest

from app.forensics.header_compliance import audit_rfc5322_headers


pytestmark = pytest.mark.unit


def test_compliant_email_passes_rfc5322_audit() -> None:
    """Well-formed RFC 5322 email with matching From/Message-ID domain yields zero anomalies."""
    raw = (
        b"From: alerts@corp.example.org\r\n"
        b"To: team@corp.example.org\r\n"
        b"Subject: Weekly Engineering Sync\r\n"
        b"Date: Wed, 23 Dec 2026 10:00:00 +0000\r\n"
        b"Message-ID: <sync-001@mail.corp.example.org>\r\n\r\n"
        b"Agenda attached."
    )
    rep = audit_rfc5322_headers(raw)
    assert rep.is_compliant is True
    assert rep.message_id_matches_from is True
    assert rep.anomalies == []


def test_duplicate_from_and_message_id_mismatch_flagged() -> None:
    """Detect multiple From headers, invalid Date, and foreign Message-ID domain."""
    raw = (
        b"From: ceo@corp.example.org\r\n"
        b"From: attacker@evil-relay.example\r\n"
        b"Subject: Wire\r\n"
        b"Date: not-a-date\r\n"
        b"Message-ID: <bulk99@unrelated-mailer.net>\r\n\r\n"
        b"Urgent"
    )
    rep = audit_rfc5322_headers(raw)
    assert rep.is_compliant is False
    assert rep.from_count == 2
    assert rep.has_valid_date is False
    joined = " ".join(rep.anomalies)
    assert "Multiple 'From' headers" in joined
    assert "Unparseable" in joined
    assert "unrelated-mailer.net" in joined
