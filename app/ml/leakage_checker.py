"""Strict train/test data-leakage and normalized-template collision auditor."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass


_URL_STRIP_RE = re.compile(r"https?://\S+")
_NUM_STRIP_RE = re.compile(r"\b\d+\b")
_WS_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class LeakageAuditReport:
    """Audit metrics quantifying exact and near-duplicate leakage across ML splits."""

    train_size: int
    test_size: int
    exact_overlap_count: int
    template_overlap_count: int
    leakage_free: bool
    train_positive_rate: float
    test_positive_rate: float
    class_balance_delta: float


def _hash_norm(text: str) -> str:
    collapsed = _WS_RE.sub(" ", text.strip().lower())
    return hashlib.sha256(collapsed.encode("utf-8")).hexdigest()


def _hash_template(text: str) -> str:
    masked = _URL_STRIP_RE.sub("<url>", text.strip().lower())
    masked = _NUM_STRIP_RE.sub("<num>", masked)
    collapsed = _WS_RE.sub(" ", masked)
    return hashlib.sha256(collapsed.encode("utf-8")).hexdigest()


def audit_split_leakage(
    x_train: Sequence[str],
    x_test: Sequence[str],
    y_train: Sequence[int],
    y_test: Sequence[int],
) -> LeakageAuditReport:
    """Verify zero exact or template-level overlap and measure stratification skew."""
    if len(x_train) != len(y_train) or len(x_test) != len(y_test):
        raise ValueError("Feature and label sequences must have equal length per split.")
    if not x_train or not x_test:
        raise ValueError("Train and test splits must both be non-empty.")

    train_exact = {_hash_norm(t) for t in x_train}
    test_exact = [_hash_norm(t) for t in x_test]
    exact_overlap = sum(1 for h in test_exact if h in train_exact)

    train_tpl = {_hash_template(t) for t in x_train}
    test_tpl = [_hash_template(t) for t in x_test]
    template_overlap = sum(1 for h in test_tpl if h in train_tpl)

    train_pos = sum(1 for v in y_train if int(v) == 1) / len(y_train)
    test_pos = sum(1 for v in y_test if int(v) == 1) / len(y_test)

    return LeakageAuditReport(
        train_size=len(x_train),
        test_size=len(x_test),
        exact_overlap_count=exact_overlap,
        template_overlap_count=template_overlap,
        leakage_free=(exact_overlap == 0 and template_overlap == 0),
        train_positive_rate=round(train_pos, 4),
        test_positive_rate=round(test_pos, 4),
        class_balance_delta=round(abs(train_pos - test_pos), 4),
    )
