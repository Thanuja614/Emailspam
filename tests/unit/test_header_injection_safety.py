"""Adversarial unit tests for sanitizer CRLF injection, CSV DDE payloads, and path traversal."""

from __future__ import annotations

import pytest

from app.security.sanitizer import (
    defang_url,
    escape_like_wildcards,
    sanitize_csv_cell,
    sanitize_filename,
    sanitize_html_excerpt,
    sanitize_plain_text,
)


pytestmark = pytest.mark.unit


def test_sanitizer_blocks_traversal_and_control_bytes() -> None:
    """Verify traversal components, UNC paths, and null/control characters are neutralized."""
    assert sanitize_filename("../../../windows/system32/cmd.exe") == "cmd.exe"
    assert sanitize_filename("..\\..\\evil\\payload?.bat") == "payload_.bat"
    assert sanitize_filename("....") == "attachment.bin"

    cleaned = sanitize_plain_text("Subject:\x00\x07\x1f  Normal\t\nText   ")
    assert "\x00" not in cleaned
    assert cleaned == "Subject: Normal Text"


def test_csv_dde_and_like_wildcard_neutralization() -> None:
    """Verify tab/whitespace-prefixed formula cells and SQL LIKE wildcards are escaped."""
    assert sanitize_csv_cell("  =HYPERLINK(\"http://bad.example\")").startswith("'")
    assert sanitize_csv_cell("\t+1+1").startswith("'")
    assert sanitize_csv_cell("-cmd|calc").startswith("'")
    assert sanitize_csv_cell("@SUM(1,2)").startswith("'")
    assert escape_like_wildcards("100%_off\\deal") == "100\\%\\_off\\\\deal"
    assert defang_url("HTTPS://Login.Example.com/auth?id=1.2") == "hxxps://Login[.]Example[.]com/auth?id=1.2"
    assert "script" not in sanitize_html_excerpt("<script>alert(1)</script>Hello <b>World</b>")
