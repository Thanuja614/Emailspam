"""Static detector for obfuscated IPv4 (DWORD/octal/hex) hosts and scriptable URI traps."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from app.intelligence.models import ObfuscatedUriResult
from app.security.sanitizer import defang_url


_SCRIPTABLE_SCHEMES = {"javascript", "vbscript", "data"}
_DWORD_RE = re.compile(r"^\d{8,10}$")
_HEX_DWORD_RE = re.compile(r"^0x[0-9a-fA-F]{1,8}$")


def _try_parse_obfuscated_ipv4(host: str) -> str | None:
    """Decode integer DWORD, hex, or multi-base/octal IPv4 encodings without standard dotted syntax."""
    cleaned = (host or "").strip().lower()
    if not cleaned:
        return None

    # Ignore already-normal dotted IPv4 addresses (handled by normal IP-literal detector).
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", cleaned) and not any(
        len(part) > 1 and part.startswith("0") for part in cleaned.split(".")
    ):
        return None

    if _DWORD_RE.match(cleaned):
        val = int(cleaned, 10)
        if 0 <= val <= 0xFFFFFFFF:
            return str(ipaddress.IPv4Address(val))

    if _HEX_DWORD_RE.match(cleaned):
        val = int(cleaned, 16)
        if 0 <= val <= 0xFFFFFFFF:
            return str(ipaddress.IPv4Address(val))

    parts = cleaned.split(".")
    if len(parts) == 4 and all(re.match(r"^(?:0x[0-9a-f]+|0[0-7]*|\d+)$", p) for p in parts):
        octets: list[int] = []
        try:
            for part in parts:
                if part.startswith("0x"):
                    num = int(part, 16)
                elif len(part) > 1 and part.startswith("0"):
                    num = int(part, 8)
                else:
                    num = int(part, 10)
                if not (0 <= num <= 255):
                    return None
                octets.append(num)
            return ".".join(str(o) for o in octets)
        except ValueError:
            return None

    return None


def inspect_obfuscated_uri(raw_uri: str) -> ObfuscatedUriResult:
    """Analyze a raw URI/href value for scriptable schemes or obfuscated IPv4 hosts."""
    text = (raw_uri or "").strip()
    parsed = urlparse(text)
    scheme = parsed.scheme.lower()
    is_scriptable = scheme in _SCRIPTABLE_SCHEMES
    reasons: list[str] = []

    if is_scriptable:
        reasons.append(f"Scriptable or inline URI scheme '{scheme}:' poses XSS/smuggling risk.")

    host = (parsed.hostname or "").strip()
    resolved_ip = _try_parse_obfuscated_ipv4(host) if host else None
    is_obf_ip = resolved_ip is not None
    if is_obf_ip:
        reasons.append(f"Obfuscated IPv4 host '{host}' decodes to IP literal {resolved_ip}.")

    return ObfuscatedUriResult(
        raw_defanged=defang_url(text[:200]),
        is_scriptable_scheme=is_scriptable,
        is_obfuscated_ip=is_obf_ip,
        resolved_dotted_ipv4=resolved_ip,
        reasons=reasons,
    )
