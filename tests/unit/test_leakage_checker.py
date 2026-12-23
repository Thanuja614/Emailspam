"""Unit tests for train/test exact and URL-masked template leakage auditing."""

from __future__ import annotations

import pytest

from app.ml.leakage_checker import audit_split_leakage


pytestmark = pytest.mark.unit


def test_clean_splits_report_leakage_free_and_stratification_balance() -> None:
    """Disjoint messages report zero exact/template overlap and balanced class ratios."""
    rep = audit_split_leakage(
        ["URGENT win free lottery cash reward", "Review architecture sprint notes"],
        ["Verify banking credentials now", "Updated deployment schedule attached"],
        [1, 0],
        [1, 0],
    )
    assert rep.leakage_free is True
    assert rep.exact_overlap_count == 0
    assert rep.template_overlap_count == 0
    assert rep.class_balance_delta == 0.0


def test_url_masked_template_collision_and_exact_overlap_caught() -> None:
    """Detect exact duplicates and identical templates differing only by campaign URL or ID."""
    rep = audit_split_leakage(
        ["Claim free reward https://a.example/111 campaign id 42", "Normal notes"],
        ["Claim free reward https://b.example/999 campaign id 88", "Normal notes"],
        [1, 0],
        [1, 0],
    )
    assert rep.leakage_free is False
    assert rep.exact_overlap_count == 1
    assert rep.template_overlap_count == 2
