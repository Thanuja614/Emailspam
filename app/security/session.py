"""Signed session cookie and CSRF token lifecycle management."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.config import Settings


@dataclass(frozen=True)
class SessionPayload:
    """Validated user session metadata extracted from a signed session cookie."""

    user_id: int
    role: str
    nonce: str


class SessionManager:
    """Manages HMAC-signed timed session tokens and session-bound CSRF tokens."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        # Distinct salts ensure a token generated for CSRF cannot be replayed as a session cookie.
        self._session_serializer = URLSafeTimedSerializer(
            secret_key=settings.SECRET_KEY,
            salt="espd-session-v1",
        )
        self._csrf_key = settings.CSRF_SECRET_KEY.encode("utf-8")

    def create_session_token(self, user_id: int, role: str, nonce: str | None = None) -> tuple[str, str]:
        """Return (signed_session_token, session_nonce) for cookie storage."""
        session_nonce = nonce or secrets.token_urlsafe(24)
        payload = {"uid": int(user_id), "role": str(role), "nonce": session_nonce}
        return self._session_serializer.dumps(payload), session_nonce

    def verify_session_token(self, token: str | None) -> SessionPayload | None:
        """Validate cookie signature and expiration, returning None if invalid or expired."""
        if not token or not isinstance(token, str):
            return None
        try:
            # Verify HMAC signature and server-side TTL before trusting any claim.
            data = self._session_serializer.loads(
                token,
                max_age=self._settings.SESSION_MAX_AGE_SECONDS,
            )
            uid = int(data["uid"])
            role = str(data["role"])
            nonce = str(data["nonce"])
            if uid <= 0 or not nonce:
                return None
            return SessionPayload(user_id=uid, role=role, nonce=nonce)
        except (BadSignature, SignatureExpired, KeyError, TypeError, ValueError):
            return None

    def generate_csrf_token(self, session_nonce: str | None = None) -> str:
        """Create a signed CSRF token bound to the active session nonce (or anonymous fallback)."""
        scope = session_nonce or "anon"
        random_salt = secrets.token_hex(16)
        message = f"{scope}:{random_salt}".encode("utf-8")
        # Bind CSRF HMAC strictly to the user's session nonce to block cross-session replay.
        sig = hmac.new(self._csrf_key, message, hashlib.sha256).hexdigest()
        return f"{random_salt}.{sig}"

    def verify_csrf_token(self, token: str | None, session_nonce: str | None = None) -> bool:
        """Validate a CSRF token in constant time against the expected session scope."""
        if not token or "." not in token:
            return False
        try:
            random_salt, provided_sig = token.split(".", 1)
        except ValueError:
            return False
        if not random_salt or not provided_sig:
            return False
        scope = session_nonce or "anon"
        expected_message = f"{scope}:{random_salt}".encode("utf-8")
        expected_sig = hmac.new(self._csrf_key, expected_message, hashlib.sha256).hexdigest()
        # Use constant-time comparison to avoid timing side channels on CSRF signatures.
        return hmac.compare_digest(expected_sig, provided_sig)
