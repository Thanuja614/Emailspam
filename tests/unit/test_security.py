"""Unit tests for password security, session cookies, CSRF tokens, sanitization, upload guard, and rate limiter."""

from __future__ import annotations

import pytest

from app.config import Settings
from app.exceptions import UploadSecurityError
from app.security.password import (
    hash_password,
    validate_password_strength,
    verify_dummy_password,
    verify_password,
)
from app.security.rate_limiter import SlidingWindowRateLimiter
from app.security.sanitizer import (
    defang_url,
    sanitize_csv_cell,
    sanitize_filename,
    sanitize_html_excerpt,
)
from app.security.session import SessionManager
from app.security.upload_guard import validate_eml_upload


pytestmark = pytest.mark.unit


def test_argon2_password_hashing_and_verification() -> None:
    pw = "SecureAnalyst!2026"
    hashed = hash_password(pw)
    assert hashed.startswith("$argon2")
    assert verify_password(hashed, pw) is True
    assert verify_password(hashed, "WrongPassword!2026") is False
    verify_dummy_password("AnyPassword")


def test_password_strength_policy_enforcement() -> None:
    assert validate_password_strength("short")
    assert validate_password_strength("alllower12!")
    assert validate_password_strength("NoSpecial12")
    assert validate_password_strength("aaaaaaaaaaaaaa")
    assert validate_password_strength("ValidPass!2026") == []
    # Long passphrase with >= 2 classes should be accepted cleanly.
    assert validate_password_strength("correct horse battery staple 99") == []


def test_session_token_signing_and_tamper_rejection() -> None:
    cfg = Settings(
        SECRET_KEY="unit-test-secret-key-at-least-32-chars-long-001",
        CSRF_SECRET_KEY="unit-test-csrf-key-at-least-32-chars-long-002",
    )
    mgr = SessionManager(cfg)
    token, nonce = mgr.create_session_token(user_id=7, role="user")
    parsed = mgr.verify_session_token(token)
    assert parsed is not None
    assert parsed.user_id == 7
    assert parsed.role == "user"
    assert parsed.nonce == nonce

    # Tampered signature must fail cleanly.
    tampered = token[:-4] + "ABCD"
    assert mgr.verify_session_token(tampered) is None


def test_csrf_token_bound_to_session_nonce() -> None:
    cfg = Settings(
        SECRET_KEY="unit-test-secret-key-at-least-32-chars-long-001",
        CSRF_SECRET_KEY="unit-test-csrf-key-at-least-32-chars-long-002",
    )
    mgr = SessionManager(cfg)
    csrf = mgr.generate_csrf_token("nonce-alpha")
    assert mgr.verify_csrf_token(csrf, "nonce-alpha") is True
    assert mgr.verify_csrf_token(csrf, "nonce-beta") is False
    assert mgr.verify_csrf_token("malformed", "nonce-alpha") is False


def test_csv_formula_injection_and_xss_sanitization() -> None:
    assert sanitize_csv_cell("=CMD|'/C calc'!A0").startswith("'")
    assert sanitize_csv_cell(" +SUM(A1:A2)").startswith("'")
    assert sanitize_csv_cell("\t@IMPORTXML()").startswith("'")
    assert sanitize_csv_cell("-2+3").startswith("'")
    assert sanitize_csv_cell("Normal Subject Line") == "Normal Subject Line"

    cleaned_html = sanitize_html_excerpt("<script>alert(1)</script><p onclick='evil()'>Hello <b>World</b></p>")
    assert "<script>" not in cleaned_html
    assert "onclick" not in cleaned_html
    assert "Hello World" in cleaned_html

    assert sanitize_filename("../../etc/passwd.eml") == "passwd.eml"
    assert defang_url("https://evil.example.com/login") == "hxxps://evil[.]example[.]com/login"


def test_upload_guard_blocks_oversized_and_disguised_binaries() -> None:
    valid_eml = b"From: a@example.com\r\nSubject: Test\r\n\r\nBody text"
    assert validate_eml_upload("../inbox/sample.eml", valid_eml, 1024 * 1024) == "sample.eml"

    with pytest.raises(UploadSecurityError):
        validate_eml_upload("malware.exe", valid_eml, 1024)

    with pytest.raises(UploadSecurityError) as exc_info:
        validate_eml_upload("huge.eml", b"Subject: Hi\n\n" + b"A" * 2000, 500)
    assert exc_info.value.status_code == 413

    with pytest.raises(UploadSecurityError):
        validate_eml_upload("disguised.eml", b"MZ\x90\x00\x03\x00Subject: fake", 1024 * 1024)

    with pytest.raises(UploadSecurityError):
        validate_eml_upload("pdf_trick.eml", b"%PDF-1.7\n1 0 obj", 1024 * 1024)


def test_sliding_window_rate_limiter_throttles_and_prunes() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=10)
    assert limiter.check_and_consume("10.0.0.1", now=100.0)[0] is True
    assert limiter.check_and_consume("10.0.0.1", now=101.0)[0] is True
    allowed, retry_after = limiter.check_and_consume("10.0.0.1", now=102.0)
    assert allowed is False
    assert retry_after >= 1

    # Window advances past 10s -> allowed again and stale keys prune cleanly.
    assert limiter.check_and_consume("10.0.0.1", now=115.0)[0] is True
    assert limiter.prune_now(now=130.0) == 0
