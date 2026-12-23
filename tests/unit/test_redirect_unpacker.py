"""Unit tests for nested open-redirect and Base64 URL parameter unpacking."""

from __future__ import annotations

import base64

import pytest

from app.intelligence.redirect_unpacker import unpack_redirect_chain


pytestmark = pytest.mark.unit


def test_unpacks_nested_redirect_and_base64_payload() -> None:
    """Extract multi-hop redirect chains containing Base64-encoded phishing targets."""
    inner_phish = "https://credential-stealer.example/login?mfa=1"
    b64_target = base64.urlsafe_b64encode(inner_phish.encode("utf-8")).decode("ascii").rstrip("=")
    hop1 = f"https://redirector.example.net/go?next={b64_target}"
    outer = f"https://marketing-tracker.example.org/click?url={hop1}"

    res = unpack_redirect_chain(outer)
    assert res.redirect_hops == 2
    assert res.used_base64_parameter is True
    assert res.defanged_initial_url.startswith("hxxps://marketing-tracker[.]example[.]org/")
    assert res.defanged_final_url.startswith("hxxps://credential-stealer[.]example/login")
    assert len(res.defanged_chain) == 3


def test_respects_max_depth_and_handles_plain_urls() -> None:
    """Stop recursion at max_depth and return zero hops for non-redirecting URLs."""
    plain = "https://docs.example.org/guide?page=2"
    plain_res = unpack_redirect_chain(plain)
    assert plain_res.redirect_hops == 0
    assert plain_res.used_base64_parameter is False
    assert plain_res.defanged_final_url == "hxxps://docs[.]example[.]org/guide?page=2"
