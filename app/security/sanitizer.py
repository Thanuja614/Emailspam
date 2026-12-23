"""Input sanitization, XSS prevention, URL defanging, and CSV injection neutralization."""

from __future__ import annotations

import os
import re
from pathlib import PurePosixPath

import bleach


_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WHITESPACE_COLLAPSE_RE = re.compile(r"\s+")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")

# Formula triggers that spreadsheet software (Excel, LibreOffice, Google Sheets) evaluate.
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@")


def sanitize_plain_text(value: str | None, max_length: int = 500, collapse_ws: bool = True) -> str:
    """Strip unsafe ASCII control characters and bound text length cleanly."""
    if not value:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", str(value))
    if collapse_ws:
        cleaned = _WHITESPACE_COLLAPSE_RE.sub(" ", cleaned).strip()
    else:
        cleaned = cleaned.strip()
    if len(cleaned) > max_length:
        return cleaned[: max_length - 3].rstrip() + "..."
    return cleaned


def sanitize_html_excerpt(raw_html_or_text: str | None, max_length: int = 1200) -> str:
    """Strip all HTML tags/scripts via Bleach so untrusted email snippets render safely as text."""
    if not raw_html_or_text:
        return ""
    stripped = bleach.clean(str(raw_html_or_text), tags=[], attributes={}, strip=True)
    return sanitize_plain_text(stripped, max_length=max_length, collapse_ws=True)


def sanitize_filename(filename: str | None, fallback: str = "attachment.bin") -> str:
    """Strip directory traversal components and unsafe characters from uploaded/attachment filenames."""
    if not filename:
        return fallback
    # Normalize Windows and POSIX separators before extracting basename.
    normalized = str(filename).replace("\\", "/")
    basename = PurePosixPath(normalized).name
    basename = os.path.basename(basename).strip().strip(".")
    safe = _SAFE_FILENAME_RE.sub("_", basename)
    if not safe or safe in {".", ".."}:
        return fallback
    return safe[:200]


def sanitize_csv_cell(value: object) -> str:
    """Neutralize CSV formula injection (DDE/Excel macros) and strip embedded newlines."""
    if value is None:
        return ""
    text = str(value).replace("\r", " ").replace("\n", " ")
    # Check both the raw start and trimmed start because prefixes after leading tabs/spaces
    # can still trigger formula evaluation in certain spreadsheet clients.
    stripped_leading = text.lstrip(" \t")
    if text.startswith(("\t", "\r")) or stripped_leading.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def defang_url(url: str) -> str:
    """Convert an active URL into non-clickable defanged notation (hxxp / [.]) for analyst safety."""
    if not url:
        return ""
    defanged = re.sub(r"(?i)^https://", "hxxps://", url.strip())
    defanged = re.sub(r"(?i)^http://", "hxxp://", defanged)
    # Defang only the host/domain separator dots while preserving readable query text where practical.
    if "://" in defanged:
        scheme, rest = defanged.split("://", 1)
        if "/" in rest:
            authority, path = rest.split("/", 1)
            authority = authority.replace(".", "[.]")
            return f"{scheme}://{authority}/{path}"
        return f"{scheme}://{rest.replace('.', '[.]')}"
    return defanged.replace(".", "[.]")


def escape_like_wildcards(term: str) -> str:
    """Escape SQL LIKE wildcard characters (%, _) so user searches act literally."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
