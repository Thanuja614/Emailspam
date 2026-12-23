"""Static nested open-redirect and Base64 parameter unpacker (never performs network calls)."""

from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import parse_qs, unquote, urlparse

from app.intelligence.models import RedirectChainResult
from app.security.sanitizer import defang_url


_REDIRECT_PARAM_KEYS = (
    "url", "u", "next", "redirect", "redirect_uri", "redirect_url",
    "target", "dest", "destination", "continue", "goto", "return", "return_to",
)
_HTTP_URL_PREFIX_RE = re.compile(r"(?i)^https?://")


def _try_decode_url_candidate(raw_val: str) -> str | None:
    """Decode percent-encoding or URL-safe Base64 if it expands into an HTTP(S) target."""
    candidate = unquote(raw_val.strip())
    if _HTTP_URL_PREFIX_RE.match(candidate):
        return candidate

    # Attempt Base64/urlsafe-Base64 decoding on padded tokens that plausibly hide HTTP URLs.
    compact = re.sub(r"\s+", "", candidate)
    if 12 <= len(compact) <= 1024 and re.match(r"^[A-Za-z0-9+/_-]+=*$", compact):
        padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
        for decoder in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                decoded = decoder(padded).decode("utf-8", errors="strict").strip()
                if _HTTP_URL_PREFIX_RE.match(decoded):
                    return decoded
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
    return None


def unpack_redirect_chain(raw_url: str, *, max_depth: int = 4) -> RedirectChainResult:
    """Iteratively extract wrapped redirect/Base64 target URLs strictly in memory."""
    cleaned_initial = (raw_url or "").strip()
    chain: list[str] = [cleaned_initial] if cleaned_initial else []
    used_b64 = False
    current = cleaned_initial

    for _ in range(max_depth):
        parsed = urlparse(current)
        if not parsed.query:
            break
        qs = parse_qs(parsed.query, keep_blank_values=False)

        next_target: str | None = None
        for key in _REDIRECT_PARAM_KEYS:
            for val in qs.get(key, []):
                decoded = _try_decode_url_candidate(val)
                if decoded and decoded != current and decoded not in chain:
                    if not _HTTP_URL_PREFIX_RE.match(unquote(val.strip())):
                        used_b64 = True
                    next_target = decoded
                    break
            if next_target:
                break

        if not next_target:
            break
        chain.append(next_target)
        current = next_target

    defanged_chain = [defang_url(item) for item in chain]
    return RedirectChainResult(
        defanged_initial_url=defanged_chain[0] if defanged_chain else "",
        defanged_final_url=defanged_chain[-1] if defanged_chain else "",
        redirect_hops=max(0, len(defanged_chain) - 1),
        used_base64_parameter=used_b64,
        defanged_chain=defanged_chain,
    )
