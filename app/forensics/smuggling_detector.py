"""Static HTML smuggling, SVG payload, and Unicode RTL override filename detector."""

from __future__ import annotations

import re

from app.forensics.models import SmugglingFinding


_BIDI_CONTROL_CHARS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}

_SMUGGLING_PATTERNS: tuple[tuple[str, str, str, re.Pattern[str], str], ...] = (
    (
        "html_smuggling",
        "blob_atob_dropper",
        "critical",
        re.compile(r"(?is)(?:new\s+Blob\s*\(|atob\s*\(|Uint8Array\s*\(|msSaveOrOpenBlob)"),
        "Constructs client-side binary Blobs or decodes Base64 payloads via JavaScript.",
    ),
    (
        "html_smuggling",
        "data_uri_embedded_payload",
        "high",
        re.compile(r"(?i)data:(?:application/octet-stream|application/x-msdownload|text/html);base64,"),
        "Embeds a Base64-encoded binary or HTML payload inline inside a data URI.",
    ),
    (
        "active_content",
        "inline_script_or_svg",
        "critical",
        re.compile(r"(?is)<(?:script|svg)\b[^>]*>.*?(?:eval\(|document\.write|onload\s*=|onerror\s*=|<script)"),
        "Contains embedded <script> tags or active SVG event handlers inside untrusted mail.",
    ),
    (
        "redirect_trap",
        "meta_refresh_redirect",
        "medium",
        re.compile(r"(?i)<meta[^>]+http-equiv\s*=\s*['\"]?refresh['\"]?[^>]*>"),
        "Uses <meta http-equiv=\"refresh\"> automatic browser redirection.",
    ),
)


def scan_html_smuggling(raw_html_or_text: str) -> list[SmugglingFinding]:
    """Scan raw HTML or body excerpts statically for smuggling/scripting payloads."""
    if not raw_html_or_text:
        return []
    findings: list[SmugglingFinding] = []
    for category, indicator, severity, pattern, explanation in _SMUGGLING_PATTERNS:
        match = pattern.search(raw_html_or_text)
        if match:
            findings.append(
                SmugglingFinding(
                    category=category,
                    indicator=indicator,
                    excerpt=match.group(0)[:80].replace("\n", " "),
                    severity=severity,
                    explanation=explanation,
                )
            )
    return findings


def detect_rlo_filename(filename: str) -> SmugglingFinding | None:
    """Detect Unicode bidirectional override characters (e.g. U+202E RLO) spoofing extensions."""
    if not filename:
        return None
    found = [ch for ch in filename if ch in _BIDI_CONTROL_CHARS]
    if not found:
        return None
    codes = ", ".join(f"U+{ord(ch):04X}" for ch in dict.fromkeys(found))
    safe_repr = "".join(f"\\u{ord(ch):04x}" if ch in _BIDI_CONTROL_CHARS else ch for ch in filename)
    return SmugglingFinding(
        category="filename_spoofing",
        indicator="unicode_bidi_override",
        excerpt=safe_repr[:80],
        severity="critical",
        explanation=f"Filename contains Unicode bidirectional control characters ({codes}) to mask real file extension.",
    )
