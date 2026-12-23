"""Unit tests for static DMARC and SPF TXT policy syntax evaluation."""

from __future__ import annotations

import pytest

from app.forensics.dmarc_spf_inspector import parse_dmarc_policy_record, parse_spf_policy_record


pytestmark = pytest.mark.unit


def test_strict_dmarc_and_spf_records_pass_cleanly() -> None:
    """Verify strict p=reject + rua and -all SPF records emit zero warnings."""
    dmarc = parse_dmarc_policy_record("v=DMARC1; p=reject; sp=reject; pct=100; adkim=s; aspf=s; rua=mailto:soc@example.org")
    assert dmarc.policy == "reject"
    assert dmarc.percentage == 100
    assert dmarc.has_aggregate_reporting is True
    assert dmarc.weaknesses == []

    spf = parse_spf_policy_record("v=spf1 include:_spf.example.org ip4:198.51.100.0/24 -all")
    assert spf.all_qualifier == "-"
    assert spf.includes_count == 1
    assert spf.is_permissive_wildcard is False
    assert spf.warnings == []


def test_weak_dmarc_none_and_permissive_spf_plus_all_flagged() -> None:
    """Detect p=none/pct<100 DMARC records and critical +all / >10 include SPF records."""
    dmarc = parse_dmarc_policy_record("v=DMARC1; p=none; pct=25")
    joined_d = " ".join(dmarc.weaknesses)
    assert "p=none" in joined_d
    assert "pct=25%" in joined_d
    assert "rua=" in joined_d

    many_includes = " ".join(f"include:s{i}.example.net" for i in range(11))
    spf = parse_spf_policy_record(f"v=spf1 {many_includes} +all")
    assert spf.is_permissive_wildcard is True
    joined_s = " ".join(spf.warnings)
    assert "+all" in joined_s
    assert "10-lookup" in joined_s
