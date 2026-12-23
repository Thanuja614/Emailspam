"""Unit tests for static DKIM-Signature tag parsing and alignment verification."""

from __future__ import annotations

import pytest

from app.forensics.dkim_inspector import parse_dkim_signature_header


pytestmark = pytest.mark.unit


def test_valid_folded_dkim_signature_aligned() -> None:
    """Parse multiline DKIM-Signature header and verify subdomain organizational alignment."""
    header = (
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d=mailer.corp.example.org;\n"
        " s=selector2026; h=from:to:subject:date; bh=47DEQpj8HBSa+; b=dGVzdHNpZw=="
    )
    info = parse_dkim_signature_header(header, from_domain="corp.example.org")
    assert info.version == "1"
    assert info.algorithm == "rsa-sha256"
    assert info.signing_domain == "mailer.corp.example.org"
    assert info.selector == "selector2026"
    assert info.body_hash_present is True
    assert info.weak_algorithm is False
    assert info.aligned_with_from is True
    assert info.warnings == []


def test_weak_rsa_sha1_and_unaligned_from_flagged() -> None:
    """Detect deprecated rsa-sha1 signing, missing 'from' in h=, and domain mismatch."""
    header = "v=1; a=rsa-sha1; d=unrelated-relay.example; s=k1; h=subject:date; bh=abc; b=xyz"
    info = parse_dkim_signature_header(header, from_domain="payroll-bank.example")
    assert info.weak_algorithm is True
    assert info.aligned_with_from is False
    joined = " ".join(info.warnings)
    assert "SHA-256" in joined
    assert "'From' header" in joined
    assert "does not align" in joined
