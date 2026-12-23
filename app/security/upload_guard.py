"""Security validation guardrails for untrusted .eml file uploads."""

from __future__ import annotations

from app.exceptions import UploadSecurityError
from app.security.sanitizer import sanitize_filename


# Known binary file magic signatures that must never pass as a text/RFC-5322 .eml message.
_BLOCKED_MAGIC_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "Windows PE executable"),
    (b"\x7fELF", "Linux ELF binary"),
    (b"PK\x03\x04", "ZIP/Office archive"),
    (b"%PDF-", "PDF document"),
    (b"\xca\xfe\xba\xbe", "Mach-O / Java class binary"),
    (b"Rar!", "RAR archive"),
    (b"\x1f\x8b\x08", "GZIP compressed binary"),
)


def validate_eml_upload(
    filename: str | None,
    payload: bytes,
    max_bytes: int,
) -> str:
    """Validate uploaded .eml filename, size bounds, and non-binary RFC-like content.

    Returns a sanitized safe filename or raises UploadSecurityError.
    """
    safe_name = sanitize_filename(filename, fallback="")
    if not safe_name or not safe_name.lower().endswith(".eml"):
        raise UploadSecurityError("Only valid .eml email message files are accepted.")

    if not payload or len(payload.strip()) == 0:
        raise UploadSecurityError("Uploaded .eml file is empty.")

    if len(payload) > max_bytes:
        raise UploadSecurityError(
            f"Uploaded .eml exceeds the maximum allowed size of {max_bytes // (1024 * 1024)} MB.",
            status_code=413,
        )

    head = payload[:32]
    for magic, label in _BLOCKED_MAGIC_SIGNATURES:
        if head.startswith(magic):
            raise UploadSecurityError(
                f"Rejected disguised binary file ({label}) masquerading as .eml."
            )

    # Reject raw binary streams containing null bytes outside base64-encoded MIME text.
    if b"\x00" in payload[:4096]:
        raise UploadSecurityError("Uploaded file contains invalid binary null bytes.")

    # Verify the outer RFC 5322 message container can be decoded as ASCII/UTF-8/Latin-1 text
    # and contains at least one recognizable header separator line or header token.
    header_sample = payload[:8192].decode("utf-8", errors="replace")
    if ":" not in header_sample:
        raise UploadSecurityError("Uploaded .eml file does not appear to contain valid RFC 5322 headers.")

    return safe_name
