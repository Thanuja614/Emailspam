"""Security primitives package for authentication, CSRF, sanitization, upload validation, and rate limiting."""

from app.security.password import (
    hash_password,
    needs_rehash,
    validate_password_strength,
    verify_dummy_password,
    verify_password,
)
from app.security.rate_limiter import SlidingWindowRateLimiter, auth_rate_limiter, analysis_rate_limiter
from app.security.sanitizer import (
    defang_url,
    escape_like_wildcards,
    sanitize_csv_cell,
    sanitize_filename,
    sanitize_html_excerpt,
    sanitize_plain_text,
)
from app.security.session import SessionManager, SessionPayload
from app.security.upload_guard import validate_eml_upload

__all__ = [
    "SessionManager",
    "SessionPayload",
    "SlidingWindowRateLimiter",
    "analysis_rate_limiter",
    "auth_rate_limiter",
    "defang_url",
    "escape_like_wildcards",
    "hash_password",
    "needs_rehash",
    "sanitize_csv_cell",
    "sanitize_filename",
    "sanitize_html_excerpt",
    "sanitize_plain_text",
    "validate_eml_upload",
    "validate_password_strength",
    "verify_dummy_password",
    "verify_password",
]
