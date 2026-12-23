"""Damerau-Levenshtein edit-distance domain typosquat similarity scorer."""

from __future__ import annotations

from app.intelligence.models import TyposquatMatchResult


CANONICAL_BRAND_DOMAINS: tuple[str, ...] = (
    "microsoft.com",
    "microsoftonline.com",
    "google.com",
    "paypal.com",
    "amazon.com",
    "apple.com",
    "icloud.com",
    "netflix.com",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "citibank.com",
    "dhl.com",
    "fedex.com",
)


def damerau_levenshtein_distance(a: str, b: str) -> int:
    """Compute optimal Damerau-Levenshtein distance allowing adjacent transpositions."""
    len_a, len_b = len(a), len(b)
    if a == b:
        return 0
    if len_a == 0:
        return len_b
    if len_b == 0:
        return len_a

    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j

    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,      # deletion
                dp[i][j - 1] + 1,      # insertion
                dp[i - 1][j - 1] + cost,  # substitution
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)  # transposition

    return dp[len_a][len_b]


def evaluate_typosquat_similarity(candidate_domain: str) -> TyposquatMatchResult | None:
    """Score registered domain similarity against canonical high-value brand domains."""
    cleaned = (candidate_domain or "").strip().lower().lstrip("@")
    if not cleaned or cleaned in CANONICAL_BRAND_DOMAINS:
        return None

    cand_label = cleaned.split(".")[0]
    best_brand = CANONICAL_BRAND_DOMAINS[0]
    best_dist = 999

    for brand in CANONICAL_BRAND_DOMAINS:
        brand_label = brand.split(".")[0]
        dist = damerau_levenshtein_distance(cand_label, brand_label)
        if dist < best_dist:
            best_dist = dist
            best_brand = brand

    max_len = max(len(cand_label), len(best_brand.split(".")[0]), 1)
    similarity = round(max(0.0, 1.0 - (best_dist / max_len)), 4)
    is_suspect = (best_dist in (1, 2)) and similarity >= 0.70

    return TyposquatMatchResult(
        candidate_domain=cleaned,
        matched_brand_domain=best_brand,
        edit_distance=best_dist,
        normalized_similarity=similarity,
        is_typosquat_suspect=is_suspect,
    )
