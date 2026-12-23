"""Password hashing (Argon2id) and password policy enforcement."""

from __future__ import annotations

import re

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError


# Argon2id configuration aligned with OWASP Password Storage recommendations.
_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=1,
    hash_len=32,
    salt_len=16,
)

# Precomputed dummy hash used when a username/email does not exist so login failure
# takes comparable Argon2 verification time, mitigating user-enumeration timing attacks.
_DUMMY_HASH = _hasher.hash("SentinelMail!TimingGuard#2026")

_UPPER_RE = re.compile(r"[A-Z]")
_LOWER_RE = re.compile(r"[a-z]")
_DIGIT_RE = re.compile(r"\d")
_SYMBOL_RE = re.compile(r"[^A-Za-z0-9\s]")


def validate_password_strength(password: str) -> list[str]:
    """Return human-readable validation errors if password violates security policy."""
    errors: list[str] = []
    if len(password) < 8:
        errors.append("Password must be at least 8 characters long.")
    if len(password) > 128:
        errors.append("Password must not exceed 128 characters.")

    # Allow strong passphrases (>=14 chars) with at least 2 character classes,
    # while standard 8-13 char passwords require upper, lower, digit, and symbol.
    if len(password) >= 14:
        classes = sum(
            bool(pattern.search(password))
            for pattern in (_UPPER_RE, _LOWER_RE, _DIGIT_RE, _SYMBOL_RE)
        )
        if classes < 2:
            errors.append("Passphrases must mix at least two character classes (e.g., letters and digits).")
    else:
        if not _UPPER_RE.search(password):
            errors.append("Password must contain at least one uppercase letter.")
        if not _LOWER_RE.search(password):
            errors.append("Password must contain at least one lowercase letter.")
        if not _DIGIT_RE.search(password):
            errors.append("Password must contain at least one digit.")
        if not _SYMBOL_RE.search(password):
            errors.append("Password must contain at least one special symbol.")
    return errors


def hash_password(password: str) -> str:
    """Hash a plaintext password with Argon2id and a unique random salt."""
    return _hasher.hash(password)


def verify_password(password_hash: str, candidate_password: str) -> bool:
    """Verify a candidate password against a stored Argon2id hash in constant time."""
    try:
        return bool(_hasher.verify(password_hash, candidate_password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_dummy_password(candidate_password: str) -> None:
    """Perform dummy Argon2 verification on missing-user login attempts."""
    verify_password(_DUMMY_HASH, candidate_password)


def needs_rehash(password_hash: str) -> bool:
    """Check whether stored password hash parameters should be upgraded transparently on login."""
    try:
        return bool(_hasher.check_needs_rehash(password_hash))
    except InvalidHashError:
        return False
