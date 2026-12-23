"""Static URL extraction and malicious/deceptive link inspection engine.

Security invariants:
- Purely static inspection: never performs DNS resolution, HTTP requests, or redirects.
- Produces defanged URL strings (hxxp:// / [.]) for safe UI and report rendering.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlparse

import tldextract
from bs4 import BeautifulSoup

from app.security.sanitizer import defang_url


# Offline snapshot mode guarantees tldextract never triggers outbound Public Suffix List fetches.
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

_URL_TEXT_RE = re.compile(
    r"(?i)\b(?:https?://[^\s<>\"'\]\)]+|www\.[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s<>\"'\]\)]*)?)"
)
_DOMAIN_LIKE_RE = re.compile(r"(?i)\b(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b")
_TRAILING_PUNCT = ".,;:!?)]}\"'"

_SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "tiny.cc", "rebrand.ly", "shorturl.at", "clck.ru",
}

_SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link", "work",
    "support", "cam", "cfd", "buzz", "rest", "zip", "mov", "icu",
}

_CREDENTIAL_PATH_TOKENS = (
    "login", "signin", "sign-in", "verify", "verification", "secure", "account",
    "update", "password", "auth", "sso", "mfa", "otp", "banking", "wallet", "confirm",
)

# High-value impersonated brands paired with their canonical registered domains.
_PROTECTED_BRANDS: dict[str, set[str]] = {
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com"},
    "google": {"google.com", "gmail.com", "accounts.google.com"},
    "apple": {"apple.com", "icloud.com"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "citibank": {"citi.com", "citibank.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "github": {"github.com"},
    "dropbox": {"dropbox.com"},
    "linkedin": {"linkedin.com"},
}

_LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})


@dataclass(frozen=True)
class UrlAnalysisItem:
    raw_url: str
    defanged_url: str
    domain: str
    registered_domain: str
    scheme: str
    is_ip_literal: bool
    is_shortener: bool
    is_punycode: bool
    has_anchor_mismatch: bool
    spoof_target_brand: str | None
    risk_score: float
    reasons: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class UrlAssessmentResult:
    urls: list[UrlAnalysisItem]
    aggregate_url_risk: float
    truncated_count: int = 0


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short domain labels."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j] + 1, prev[j + 1] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def _string_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _is_ip_address(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _detect_brand_typosquat(
    domain: str, registered_domain: str
) -> tuple[str | None, str | None]:
    """Detect brand impersonation via edit distance, leetspeak, or combo-squatting."""
    if not domain:
        return None, None

    ext = _TLD_EXTRACTOR(domain)
    sld = (ext.domain or "").lower()
    sub = (ext.subdomain or "").lower()
    normalized_sld = sld.translate(_LEET_MAP).replace("rn", "m").replace("vv", "w")
    full_host = domain.lower()
    normalized_host = full_host.translate(_LEET_MAP).replace("rn", "m").replace("vv", "w")
    sld_segments = [seg for seg in normalized_sld.split("-") if seg]

    for brand, official_domains in _PROTECTED_BRANDS.items():
        if registered_domain in official_domains:
            return None, None

        # Combo-squatting and leetspeak host embedding (e.g., "micros0ft-auth-check.top")
        if (brand in full_host or brand in normalized_host) and registered_domain not in official_domains:
            return brand, f"Domain references or mimics brand '{brand}' outside official domains"

        # Typosquatting on second-level domain or hyphenated label tokens (e.g., "paypa1", "micros0ft-login")
        if len(brand) >= 5 and sld:
            if normalized_sld == brand and sld != brand:
                return brand, f"Homoglyph/leetspeak impersonation of '{brand}' ({sld})"
            for candidate_label in [normalized_sld, *sld_segments]:
                dist = _levenshtein(candidate_label, brand)
                if 1 <= dist <= 1 or (len(brand) >= 7 and dist <= 2):
                    return brand, f"Domain label '{sld}' closely mimics brand '{brand}' (edit distance {dist})"

        if (brand in sub or brand in sub.translate(_LEET_MAP)) and registered_domain not in official_domains:
            return brand, f"Subdomain embeds '{brand}' while hosted on '{registered_domain}'"

    return None, None


class UrlAnalyzerService:
    """Extracts and evaluates URLs statically from plain text and HTML email bodies."""

    def __init__(self, max_urls: int = 100) -> None:
        self.max_urls = max_urls

    def analyze_email_urls(self, plain_body: str, html_body: str) -> UrlAssessmentResult:
        """Collect unique URLs across text and HTML anchors, then score each indicator."""
        anchor_map: dict[str, set[str]] = {}
        ordered_urls: list[str] = []
        seen_urls: set[str] = set()

        def _add_candidate(raw: str, visible_text: str | None = None) -> None:
            cleaned = raw.strip().rstrip(_TRAILING_PUNCT)
            if not cleaned:
                return
            if cleaned.lower().startswith("www."):
                cleaned = "http://" + cleaned
            parsed = urlparse(cleaned)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
                return
            if visible_text:
                anchor_map.setdefault(cleaned, set()).add(visible_text.strip())
            if cleaned not in seen_urls:
                seen_urls.add(cleaned)
                ordered_urls.append(cleaned)

        # 1. Inspect HTML <a href="..."> links first and remove anchor inner text so spoofed
        # display URLs (e.g. <a href="evil">https://paypal.com</a>) are not treated as target links.
        non_anchor_html_text = ""
        if html_body:
            soup = BeautifulSoup(html_body[:150_000], "html.parser")
            for anchor in soup.find_all("a", href=True):
                href = str(anchor.get("href", ""))
                visible = anchor.get_text(" ", strip=True)
                _add_candidate(href, visible_text=visible)
                anchor.decompose()
            non_anchor_html_text = soup.get_text(" ", strip=True)

        # 2. Scan plain text and non-anchor HTML text for bare URLs.
        for source in (plain_body, non_anchor_html_text):
            if not source:
                continue
            for match in _URL_TEXT_RE.finditer(source[:150_000]):
                _add_candidate(match.group(0))

        truncated = max(0, len(ordered_urls) - self.max_urls)
        bounded_urls = ordered_urls[: self.max_urls]
        items = [
            self._inspect_single_url(url, anchor_map.get(url, set()))
            for url in bounded_urls
        ]

        if not items:
            return UrlAssessmentResult(urls=[], aggregate_url_risk=0.0, truncated_count=truncated)

        sorted_scores = sorted((item.risk_score for item in items), reverse=True)
        peak = sorted_scores[0]
        # Aggregate URL risk is driven by the worst link plus weighted secondary suspicious links.
        secondary_bonus = sum(score * 0.15 for score in sorted_scores[1:4] if score >= 25.0)
        aggregate = min(100.0, round(peak + secondary_bonus, 1))
        return UrlAssessmentResult(urls=items, aggregate_url_risk=aggregate, truncated_count=truncated)

    def _inspect_single_url(self, raw_url: str, visible_texts: set[str]) -> UrlAnalysisItem:
        parsed = urlparse(raw_url)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc
        has_userinfo_at = "@" in netloc

        # Isolate host portion even if username@password obfuscation or port is present.
        host_port = netloc.rsplit("@", 1)[-1]
        if host_port.startswith("[") and "]" in host_port:
            domain = host_port.split("]", 1)[0].lstrip("[")
            port = parsed.port
        else:
            domain = host_port.split(":", 1)[0].lower()
            port = parsed.port

        is_ip = _is_ip_address(domain)
        ext = _TLD_EXTRACTOR(domain) if not is_ip else None
        registered_domain = (
            ext.top_domain_under_public_suffix.lower()
            if ext and ext.top_domain_under_public_suffix
            else domain
        )
        suffix = (ext.suffix or "").lower() if ext else ""
        subdomain_parts = [p for p in (ext.subdomain or "").split(".") if p] if ext else []

        is_shortener = registered_domain in _SHORTENER_DOMAINS or domain in _SHORTENER_DOMAINS
        is_punycode = "xn--" in domain or any(ord(ch) > 127 for ch in domain)

        reasons: list[str] = []
        risk = 0.0

        # Inspect visible anchor text for domain spoofing while ignoring generic CTA labels.
        has_anchor_mismatch = False
        for visible in visible_texts:
            dom_match = _DOMAIN_LIKE_RE.search(visible)
            if dom_match:
                shown_host = dom_match.group(1).lower()
                shown_ext = _TLD_EXTRACTOR(shown_host)
                shown_reg = (shown_ext.top_domain_under_public_suffix or shown_host).lower()
                if shown_reg and shown_reg != registered_domain and not domain.endswith("." + shown_reg):
                    has_anchor_mismatch = True
                    risk += 55.0
                    reasons.append(f"Anchor text displays '{shown_host}' but links to '{domain}'")
                    break

        # Browsers authenticate against the host after '@', discarding text before '@' as userinfo.
        if has_userinfo_at:
            risk += 50.0
            reasons.append("URL uses '@' userinfo trick to obscure true destination host")

        if is_ip:
            risk += 45.0
            reasons.append(f"Uses raw IP address literal ({domain}) instead of a registered domain")

        # IDN punycode or non-ASCII glyphs frequently mask Cyrillic/Greek lookalike spoofs.
        if is_punycode:
            risk += 45.0
            reasons.append("Contains punycode ('xn--') or non-ASCII IDN homograph characters")

        # Flag shorteners statically; never expand them via outbound HTTP redirects.
        if is_shortener:
            risk += 30.0
            reasons.append(f"Uses URL shortener ({registered_domain}) hiding final destination")

        brand, brand_reason = _detect_brand_typosquat(domain, registered_domain)
        if brand and brand_reason:
            risk += 45.0
            reasons.append(brand_reason)

        if port is not None and port not in {80, 443}:
            risk += 20.0
            reasons.append(f"Specifies non-standard HTTP port (:{port})")

        if suffix in _SUSPICIOUS_TLDS:
            risk += 20.0
            reasons.append(f"Hosted on high-abuse top-level domain (.{suffix})")

        if len(subdomain_parts) >= 3:
            risk += 18.0
            reasons.append(f"Excessive subdomain nesting ({len(subdomain_parts)} levels)")

        path_query = f"{parsed.path} {parsed.query}".lower()
        cred_hits = [tok for tok in _CREDENTIAL_PATH_TOKENS if tok in path_query]
        if cred_hits:
            risk += 18.0 if scheme == "http" else 10.0
            if scheme == "http":
                reasons.append(f"Unencrypted HTTP link contains credential/auth keywords ({', '.join(cred_hits[:3])})")
            else:
                reasons.append(f"URL path contains credential/verification keywords ({', '.join(cred_hits[:3])})")

        # Detect embedded open-redirect parameters (?redirect=http://... or ?next=https://...)
        query_params = parse_qs(parsed.query)
        for key in ("redirect", "next", "url", "target", "dest", "continue"):
            vals = query_params.get(key, [])
            if any("http" in v.lower() for v in vals):
                risk += 22.0
                reasons.append(f"Contains embedded redirect parameter ('{key}=...')")
                break

        if len(raw_url) >= 120 or _string_entropy(parsed.path + parsed.query) >= 4.7:
            risk += 10.0
            reasons.append("Unusually long or high-entropy URL path/query string")

        risk = min(100.0, round(risk, 1))
        if not reasons:
            reasons.append("No static malicious URL structural anomalies detected.")

        return UrlAnalysisItem(
            raw_url=raw_url,
            defanged_url=defang_url(raw_url),
            domain=domain,
            registered_domain=registered_domain,
            scheme=scheme,
            is_ip_literal=is_ip,
            is_shortener=is_shortener,
            is_punycode=is_punycode,
            has_anchor_mismatch=has_anchor_mismatch,
            spoof_target_brand=brand,
            risk_score=risk,
            reasons=reasons,
        )
