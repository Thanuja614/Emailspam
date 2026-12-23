"""NLP text preprocessing, obfuscation normalization, lexical analysis, and keyword scanning.

Designed for both real-time single-email inspection and leakage-free Scikit-learn training.
Falls back gracefully to deterministic built-in tokenization and stop words if NLTK
corpora are absent in restricted/offline environments.
"""

from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import nltk
from bs4 import BeautifulSoup
from nltk.stem import PorterStemmer


# Precompiled patterns eliminate per-request regex compilation overhead.
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_URL_RE = re.compile(r"(?i)\b(?:https?|hxxps?|ftp)://[^\s<>\"']+|www\.[^\s<>\"']+")
_EMAIL_ADDR_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CURRENCY_RE = re.compile(r"(?:[$€£¥₹]\s?\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s?(?:usd|eur|gbp|btc|usdt)\b)", re.I)
_NUMBER_RE = re.compile(r"\b\d+(?:[.,]\d+)?\b")
_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,35}")
_WHITESPACE_RE = re.compile(r"\s+")
_HTML_TAG_HINT_RE = re.compile(r"<(?:html|body|div|p|a|table|span|script|style|br)\b", re.I)

# Preserve high-signal negations and security imperative words during stop-word removal.
_KEEP_SIGNAL_WORDS = {
    "not", "no", "never", "now", "urgent", "immediately", "verify", "confirm",
    "suspended", "locked", "free", "win", "winner", "click", "login", "password",
}

_FALLBACK_STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "been", "being", "by", "can", "could",
    "did", "do", "does", "doing", "for", "from", "had", "has", "have", "having", "he",
    "her", "here", "hers", "him", "his", "how", "i", "if", "in", "into", "is", "it",
    "its", "just", "me", "more", "most", "my", "of", "on", "once", "only", "or", "other",
    "our", "ours", "out", "over", "own", "same", "she", "should", "so", "some", "such",
    "than", "that", "the", "their", "theirs", "them", "then", "there", "these", "they",
    "this", "those", "through", "to", "too", "under", "until", "up", "very", "was",
    "we", "were", "what", "when", "where", "which", "while", "who", "whom", "why",
    "will", "with", "would", "you", "your", "yours",
}

# Categorized suspicious phrase patterns for interpretable content flagging.
_SUSPICIOUS_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("financial_lure", "lottery_or_cash_prize", re.compile(r"\b(?:congratulations|cash\s+prize|claim\s+your\s+reward|lottery|inheritance|million\s+dollars|unclaimed\s+funds)\b", re.I)),
    ("promo_spam", "aggressive_marketing", re.compile(r"\b(?:100%\s+free|act\s+now|limited\s+time\s+offer|guaranteed\s+income|work\s+from\s+home|risk\s*-?\s*free|buy\s+now|miracle\s+cure)\b", re.I)),
    ("crypto_scam", "crypto_airdrop_or_wallet", re.compile(r"\b(?:crypto\s+airdrop|connect\s+wallet|seed\s+phrase|recovery\s+phrase|bitcoin\s+giveaway|double\s+your\s+btc)\b", re.I)),
    ("urgency_manipulation", "deadline_pressure", re.compile(r"\b(?:within\s+\d+\s+hours?|expires?\s+today|final\s+(?:notice|warning)|immediate\s+action\s+required|failure\s+to\s+comply|avoid\s+suspension)\b", re.I)),
    ("credential_harvest", "sensitive_credential_request", re.compile(r"\b(?:verify\s+your\s+(?:account|password|identity)|reset\s+your\s+password|enter\s+your\s+(?:pin|otp|ssn|passcode)|confirm\s+banking\s+details|update\s+payment\s+method)\b", re.I)),
)


@dataclass(frozen=True)
class SuspiciousKeywordMatch:
    category: str
    pattern_name: str
    matched_text: str


@dataclass(frozen=True)
class LexicalStats:
    char_count: int
    word_count: int
    uppercase_ratio: float
    digit_ratio: float
    exclamation_count: int
    currency_mention_count: int
    url_token_count: int
    zero_width_obfuscation_count: int
    html_tag_density: float


def configure_nltk_paths(nltk_data_dir: Path | None = None) -> None:
    """Register local NLTK data directory so lookup never attempts unplanned network calls."""
    if nltk_data_dir and str(nltk_data_dir) not in nltk.data.path:
        nltk.data.path.insert(0, str(nltk_data_dir))
    env_dir = os.environ.get("NLTK_DATA")
    if env_dir and env_dir not in nltk.data.path:
        nltk.data.path.insert(0, env_dir)


def _load_stopwords(nltk_data_dir: Path | None = None) -> set[str]:
    configure_nltk_paths(nltk_data_dir)
    try:
        words = set(nltk.corpus.stopwords.words("english"))
        return words - _KEEP_SIGNAL_WORDS
    except LookupError:
        return set(_FALLBACK_STOPWORDS)


_FALLBACK_STEMMER = PorterStemmer()


@lru_cache(maxsize=65536)
def _cached_stem(token: str) -> str:
    """Memoize Porter stemming across repeated vocabulary tokens for high corpus throughput."""
    return _FALLBACK_STEMMER.stem(token)


class TextPreprocessor:
    """Deterministic NLP normalizer, tokenizer, lexical feature extractor, and phrase scanner."""

    def __init__(self, nltk_data_dir: Path | None = None, use_stemming: bool = True) -> None:
        configure_nltk_paths(nltk_data_dir)
        self._stopwords = _load_stopwords(nltk_data_dir)
        self._stemmer = PorterStemmer() if use_stemming else None
        self._punkt_available = self._check_punkt_available()

    @staticmethod
    def _check_punkt_available() -> bool:
        try:
            nltk.data.find("tokenizers/punkt_tab")
            return True
        except LookupError:
            try:
                nltk.data.find("tokenizers/punkt")
                return True
            except LookupError:
                return False

    @staticmethod
    def strip_html_to_text(raw_text: str, max_chars: int = 120_000) -> str:
        """Convert HTML markup into readable plain text while removing scripts and styles."""
        if not raw_text:
            return ""
        clipped = raw_text[:max_chars]
        if not _HTML_TAG_HINT_RE.search(clipped):
            return clipped
        soup = BeautifulSoup(clipped, "html.parser")
        for tag in soup(["script", "style", "noscript", "head"]):
            tag.decompose()
        return soup.get_text(separator=" ", strip=True)

    @staticmethod
    def normalize_obfuscation(text: str) -> tuple[str, int]:
        """Strip zero-width obfuscation glyphs and apply NFKC normalization."""
        if not text:
            return "", 0
        zw_matches = _ZERO_WIDTH_RE.findall(text)
        without_zw = _ZERO_WIDTH_RE.sub("", text)
        normalized = unicodedata.normalize("NFKC", without_zw)
        return normalized, len(zw_matches)

    def tokenize(self, text: str) -> list[str]:
        """Tokenize cleaned text using NLTK punkt when available, else regex word splitting."""
        if not text:
            return []
        if self._punkt_available:
            try:
                raw_tokens = nltk.word_tokenize(text)
                tokens: list[str] = []
                for tok in raw_tokens:
                    if tok in {"tok_url", "tok_email", "tok_money", "tok_num"}:
                        tokens.append(tok)
                    else:
                        tokens.extend(_TOKEN_RE.findall(tok.lower()))
                return tokens
            except LookupError:
                self._punkt_available = False
        return _TOKEN_RE.findall(text.lower())

    def preprocess_for_ml(self, raw_text: str, subject: str = "") -> str:
        """Normalize subject + body into space-joined tokens for TF-IDF vectorization."""
        combined = f"{subject} {self.strip_html_to_text(raw_text)}".strip()
        if not combined:
            return ""
        clean, _ = self.normalize_obfuscation(combined)
        # Mask volatile literal identifiers into stable semantic tokens to improve generalization.
        masked = _URL_RE.sub(" tok_url ", clean)
        masked = _EMAIL_ADDR_RE.sub(" tok_email ", masked)
        masked = _CURRENCY_RE.sub(" tok_money ", masked)
        masked = _NUMBER_RE.sub(" tok_num ", masked)
        masked = _WHITESPACE_RE.sub(" ", masked).lower()

        tokens = self.tokenize(masked)
        filtered: list[str] = []
        for token in tokens:
            if token in self._stopwords or len(token) < 2:
                continue
            if token.startswith("tok_"):
                filtered.append(token)
            elif self._stemmer is not None:
                filtered.append(_cached_stem(token))
            else:
                filtered.append(token)
        return " ".join(filtered)

    def preprocess_batch(self, texts: list[str]) -> list[str]:
        """Vectorization-ready batch transformation helper."""
        return [self.preprocess_for_ml(item) for item in texts]

    def extract_lexical_stats(self, raw_text: str, html_body: str = "") -> LexicalStats:
        """Compute deterministic structural and stylistic spam/phishing indicators."""
        plain = self.strip_html_to_text(raw_text)
        normalized, zw_count = self.normalize_obfuscation(plain)
        char_count = len(normalized)
        alpha_chars = [ch for ch in normalized if ch.isalpha()]
        upper_chars = [ch for ch in alpha_chars if ch.isupper()]
        digit_chars = [ch for ch in normalized if ch.isdigit()]

        words = [w for w in normalized.split() if w]
        html_tags = len(re.findall(r"<[a-zA-Z][^>]*>", html_body or raw_text))
        html_density = min(1.0, round(html_tags / max(1, len(words) + 5), 4)) if (html_body or "<" in raw_text) else 0.0

        return LexicalStats(
            char_count=char_count,
            word_count=len(words),
            uppercase_ratio=round(len(upper_chars) / max(1, len(alpha_chars)), 4),
            digit_ratio=round(len(digit_chars) / max(1, char_count), 4),
            exclamation_count=normalized.count("!"),
            currency_mention_count=len(_CURRENCY_RE.findall(normalized)),
            url_token_count=len(_URL_RE.findall(raw_text or "")),
            zero_width_obfuscation_count=zw_count,
            html_tag_density=html_density,
        )

    def scan_suspicious_phrases(self, subject: str, body_text: str) -> list[SuspiciousKeywordMatch]:
        """Scan subject and normalized visible body for categorized suspicious phrases."""
        combined = f"{subject}\n{self.strip_html_to_text(body_text)}"
        normalized, _ = self.normalize_obfuscation(combined)
        matches: list[SuspiciousKeywordMatch] = []
        seen: set[tuple[str, str]] = set()
        for category, pattern_name, regex in _SUSPICIOUS_PATTERNS:
            for m in regex.finditer(normalized):
                snippet = m.group(0).strip()
                key = (pattern_name, snippet.lower())
                if key not in seen:
                    seen.add(key)
                    matches.append(
                        SuspiciousKeywordMatch(
                            category=category,
                            pattern_name=pattern_name,
                            matched_text=snippet[:120],
                        )
                    )
        return matches
