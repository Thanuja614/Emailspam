"""Leakage-free Scikit-learn feature engineering pipeline (TF-IDF + scaled lexical signals)."""

from __future__ import annotations

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import MinMaxScaler

from app.services.text_preprocessor import TextPreprocessor


class NormalizedTextTransformer(BaseEstimator, TransformerMixin):
    """Stateless transformer normalizing raw email text before TF-IDF fitting."""

    def __init__(self, use_stemming: bool = True) -> None:
        self.use_stemming = use_stemming
        self._prep: TextPreprocessor | None = None

    def _get_prep(self) -> TextPreprocessor:
        if self._prep is None:
            self._prep = TextPreprocessor(use_stemming=self.use_stemming)
        return self._prep

    def fit(self, X: list[str], y: object = None) -> "NormalizedTextTransformer":
        # Stateless normalization requires no corpus statistics, preventing test leakage.
        return self

    def transform(self, X: list[str]) -> list[str]:
        prep = self._get_prep()
        return [prep.preprocess_for_ml(str(item)) for item in X]


class LexicalNumericTransformer(BaseEstimator, TransformerMixin):
    """Extracts non-negative numeric lexical spam cues for FeatureUnion fusion."""

    FEATURE_NAMES = (
        "uppercase_ratio",
        "digit_ratio",
        "exclamation_density",
        "currency_mentions",
        "url_count",
        "zero_width_chars",
        "html_tag_density",
    )

    def __init__(self) -> None:
        self._prep: TextPreprocessor | None = None

    def _get_prep(self) -> TextPreprocessor:
        if self._prep is None:
            self._prep = TextPreprocessor(use_stemming=False)
        return self._prep

    def fit(self, X: list[str], y: object = None) -> "LexicalNumericTransformer":
        # Row-wise lexical statistics are strictly stateless prior to MinMaxScaler fitting.
        return self

    def transform(self, X: list[str]) -> np.ndarray:
        prep = self._get_prep()
        rows: list[list[float]] = []
        for raw_item in X:
            text = str(raw_item)
            stats = prep.extract_lexical_stats(text)
            excl_density = min(1.0, stats.exclamation_count / max(1, stats.word_count + 5))
            # Clamp unbounded counts so extreme spam messages do not skew scaling ranges.
            rows.append(
                [
                    float(stats.uppercase_ratio),
                    float(stats.digit_ratio),
                    float(excl_density),
                    float(min(20, stats.currency_mention_count)),
                    float(min(30, stats.url_token_count)),
                    float(min(50, stats.zero_width_obfuscation_count)),
                    float(stats.html_tag_density),
                ]
            )
        return np.asarray(rows, dtype=np.float64)


def build_feature_union(max_features: int = 20_000, min_df: int = 2) -> FeatureUnion:
    """Build combined TF-IDF n-gram + MinMax-scaled lexical feature extractor.

    Because MinMaxScaler bounds all lexical features to [0, 1] and TF-IDF outputs
    non-negative weights, MultinomialNB, LogisticRegression, and RandomForest can all
    consume the exact same unified feature pipeline inside fit() without data leakage.
    """
    tfidf_branch = Pipeline(
        steps=[
            ("normalize", NormalizedTextTransformer(use_stemming=True)),
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    max_features=max_features,
                    min_df=min_df,
                    max_df=0.95,
                    sublinear_tf=True,
                ),
            ),
        ]
    )
    lexical_branch = Pipeline(
        steps=[
            ("lexical", LexicalNumericTransformer()),
            ("scale", MinMaxScaler()),
        ]
    )
    return FeatureUnion(
        transformer_list=[
            ("tfidf_branch", tfidf_branch),
            ("lexical_branch", lexical_branch),
        ]
    )
