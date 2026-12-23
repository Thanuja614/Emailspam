"""Character-level entropy and text obfuscation signal extractor."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class CharacterSignals:
    """Compact numerical profile capturing character obfuscation patterns in email text."""

    char_entropy: float
    vowel_ratio: float
    digit_letter_ratio: float
    max_repeated_char_run: int
    non_ascii_ratio: float


def compute_character_signals(text: str) -> CharacterSignals:
    """Extract statistical character distribution signals cleanly on bounded input text."""
    sample = (text or "")[:20_000]
    if not sample:
        return CharacterSignals(0.0, 0.0, 0.0, 0, 0.0)

    counts = Counter(sample)
    total = len(sample)
    entropy = -sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0)

    letters = sum(1 for ch in sample if ch.isalpha())
    vowels = sum(1 for ch in sample.lower() if ch in "aeiou")
    digits = sum(1 for ch in sample if ch.isdigit())
    non_ascii = sum(1 for ch in sample if ord(ch) > 127)

    max_run = 1
    cur_run = 1
    prev = sample[0]
    for ch in sample[1:]:
        if ch == prev and not ch.isspace():
            cur_run += 1
            if cur_run > max_run:
                max_run = cur_run
        else:
            cur_run = 1
            prev = ch

    return CharacterSignals(
        char_entropy=round(entropy, 4),
        vowel_ratio=round(vowels / letters, 4) if letters else 0.0,
        digit_letter_ratio=round(digits / max(letters, 1), 4),
        max_repeated_char_run=max_run,
        non_ascii_ratio=round(non_ascii / total, 4),
    )
