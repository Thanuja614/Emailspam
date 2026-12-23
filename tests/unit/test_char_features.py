"""Unit tests for character-level entropy and obfuscation feature extraction."""

from __future__ import annotations

import pytest

from app.ml.char_features import compute_character_signals


pytestmark = pytest.mark.unit


def test_obfuscated_spam_exhibits_repeated_runs_and_non_ascii_ratio() -> None:
    """Detect obfuscated punctuation/character elongation and non-ASCII density."""
    spam_text = "FREE!!!!!! \u041eFF\u0415R 9999999 $$$ WIIIIIIIN"
    sig = compute_character_signals(spam_text)
    assert sig.max_repeated_char_run >= 6
    assert sig.non_ascii_ratio > 0.0
    assert sig.char_entropy > 2.0


def test_empty_and_normal_prose_bounds() -> None:
    """Verify empty text returns zeroed features and natural English stays bounded."""
    empty = compute_character_signals("")
    assert empty.char_entropy == 0.0
    assert empty.max_repeated_char_run == 0

    normal = compute_character_signals("Good morning team, please review our meeting notes.")
    assert 0.25 <= normal.vowel_ratio <= 0.55
    assert normal.non_ascii_ratio == 0.0
