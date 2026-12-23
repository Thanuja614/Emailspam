"""Static mixed-script Unicode confusable and IDN punycode spoofing detector."""

from __future__ import annotations

import unicodedata

from app.forensics.models import HomoglyphFinding


# Common Cyrillic/Greek/Latin-ext homoglyphs abused in IDN phishing attacks.
_CONFUSABLE_CHAR_MAP: dict[str, str] = {
    "\u0430": "a",  # Cyrillic а
    "\u0410": "a",
    "\u0435": "e",  # Cyrillic е
    "\u0415": "e",
    "\u043e": "o",  # Cyrillic о
    "\u041e": "o",
    "\u0440": "p",  # Cyrillic р
    "\u0420": "p",
    "\u0441": "c",  # Cyrillic с
    "\u0421": "c",
    "\u0443": "y",  # Cyrillic у
    "\u0445": "x",  # Cyrillic х
    "\u0425": "x",
    "\u0456": "i",  # Cyrillic і
    "\u0458": "j",  # Cyrillic ј
    "\u0455": "s",  # Cyrillic ѕ
    "\u04bb": "h",  # Cyrillic һ
    "\u0501": "d",  # Cyrillic ԁ
    "\u03b1": "a",  # Greek α
    "\u03bf": "o",  # Greek ο
    "\u03c1": "p",  # Greek ρ
    "\u03ba": "k",  # Greek κ
    "\u03b9": "i",  # Greek ι
    "\u03bd": "v",  # Greek ν
    "\u03c7": "x",  # Greek χ
    "\u03b5": "e",  # Greek ε
    "\u0131": "i",  # Latin dotless ı
}

_PROTECTED_BRAND_KEYWORDS = (
    "microsoft", "google", "paypal", "amazon", "apple",
    "netflix", "chase", "bankofamerica", "wellsfargo", "citibank", "dhl", "fedex",
)


def decode_idna_hostname(hostname: str) -> tuple[str, bool]:
    """Decode xn-- punycode labels safely into Unicode form without DNS queries."""
    cleaned = (hostname or "").strip().lower().rstrip(".")
    if not cleaned:
        return "", False
    has_punycode = "xn--" in cleaned
    if not has_punycode:
        return cleaned, False
    try:
        decoded_labels: list[str] = []
        for label in cleaned.split("."):
            if label.startswith("xn--"):
                decoded_labels.append(label.encode("ascii").decode("idna"))
            else:
                decoded_labels.append(label)
        return ".".join(decoded_labels), True
    except UnicodeError:
        return cleaned, True


def _extract_scripts(text: str) -> list[str]:
    scripts: set[str] = set()
    for ch in text:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            if name:
                scripts.add(name.split()[0])
    return sorted(scripts)


def to_latin_skeleton(text: str) -> str:
    """Fold Unicode confusables and leetspeak lookalikes into an ASCII comparison skeleton."""
    normalized = unicodedata.normalize("NFKC", text)
    mapped = "".join(_CONFUSABLE_CHAR_MAP.get(ch, ch) for ch in normalized.lower())
    return mapped.replace("0", "o").replace("1", "l").replace("rn", "m")


def inspect_domain_homoglyphs(hostname: str) -> HomoglyphFinding | None:
    """Inspect one hostname for IDN homograph or confusable brand impersonation."""
    decoded, is_punycode = decode_idna_hostname(hostname)
    if not decoded:
        return None

    scripts = _extract_scripts(decoded)
    non_latin_scripts = [s for s in scripts if s != "LATIN"]
    skeleton = to_latin_skeleton(decoded)

    matched_brand: str | None = None
    for brand in _PROTECTED_BRAND_KEYWORDS:
        canonical = f"{brand}.com"
        if brand in skeleton and canonical not in decoded:
            matched_brand = brand
            break

    has_mixed_scripts = len(scripts) > 1 or bool(non_latin_scripts and "LATIN" in scripts)
    if not (non_latin_scripts or is_punycode or matched_brand):
        return None

    reasons: list[str] = []
    if is_punycode:
        reasons.append("Punycode (xn--) domain expands to internationalized characters")
    if has_mixed_scripts or non_latin_scripts:
        reasons.append(f"Contains non-Latin/mixed scripts ({', '.join(scripts)})")
    if matched_brand:
        reasons.append(f"Visual skeleton matches protected brand '{matched_brand}'")

    severity = "critical" if (has_mixed_scripts or (is_punycode and matched_brand)) else "high"
    return HomoglyphFinding(
        raw_value=hostname,
        decoded_unicode=decoded,
        latin_skeleton=skeleton,
        matched_brand=matched_brand,
        mixed_scripts=scripts,
        is_punycode=is_punycode,
        severity=severity,
        explanation="; ".join(reasons) + ".",
    )
