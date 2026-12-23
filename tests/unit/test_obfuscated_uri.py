"""Unit tests for obfuscated IPv4 (DWORD/octal/hex) and scriptable URI detection."""

from __future__ import annotations

import pytest

from app.intelligence.obfuscated_uri import inspect_obfuscated_uri


pytestmark = pytest.mark.unit


def test_decodes_dword_octal_and_hex_ipv4_hosts() -> None:
    """Detect decimal DWORD, octal dotted, and hex hostnames disguising raw IPs."""
    # 198.51.100.1 -> (198<<24)|(51<<16)|(100<<8)|1 = 3325256705
    dword_res = inspect_obfuscated_uri("http://3325256705/login")
    assert dword_res.is_obfuscated_ip is True
    assert dword_res.resolved_dotted_ipv4 == "198.51.100.1"

    octal_res = inspect_obfuscated_uri("http://0306.0063.0144.0001/auth")
    assert octal_res.is_obfuscated_ip is True
    assert octal_res.resolved_dotted_ipv4 == "198.51.100.1"

    hex_res = inspect_obfuscated_uri("http://0xc6336401/verify")
    assert hex_res.is_obfuscated_ip is True
    assert hex_res.resolved_dotted_ipv4 == "198.51.100.1"


def test_detects_scriptable_schemes_and_ignores_normal_https() -> None:
    """Flag javascript: and data: URIs while leaving normal HTTPS domains clear."""
    js_res = inspect_obfuscated_uri("javascript:alert(document.cookie)")
    assert js_res.is_scriptable_scheme is True

    data_res = inspect_obfuscated_uri("data:text/html;base64,PGh0bWw+PC9odG1sPg==")
    assert data_res.is_scriptable_scheme is True

    clean = inspect_obfuscated_uri("https://portal.example.org/dashboard")
    assert clean.is_scriptable_scheme is False
    assert clean.is_obfuscated_ip is False
    assert clean.reasons == []
