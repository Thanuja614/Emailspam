"""Unit tests for Damerau-Levenshtein domain typosquat similarity scoring."""

from __future__ import annotations

import pytest

from app.intelligence.typosquat_scorer import (
    damerau_levenshtein_distance,
    evaluate_typosquat_similarity,
)


pytestmark = pytest.mark.unit


def test_detects_single_edit_and_transposition_typosquats() -> None:
    """Detect transposed characters (mcirosoft) and single-character substitutions (paypai)."""
    assert damerau_levenshtein_distance("mcirosoft", "microsoft") == 1
    match1 = evaluate_typosquat_similarity("mcirosoft.com")
    assert match1 is not None
    assert match1.matched_brand_domain == "microsoft.com"
    assert match1.edit_distance == 1
    assert match1.is_typosquat_suspect is True

    match2 = evaluate_typosquat_similarity("paypai.net")
    assert match2 is not None
    assert match2.matched_brand_domain == "paypal.com"
    assert match2.is_typosquat_suspect is True


def test_official_domains_and_unrelated_hosts_are_not_flagged() -> None:
    """Exact official domains return None; distant domains yield is_typosquat_suspect=False."""
    assert evaluate_typosquat_similarity("microsoft.com") is None
    unrelated = evaluate_typosquat_similarity("university-research-portal.edu")
    assert unrelated is not None
    assert unrelated.is_typosquat_suspect is False
