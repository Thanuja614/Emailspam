"""Static magic-byte signature classifier and extension-spoof detector."""

from __future__ import annotations

from pathlib import PurePosixPath

from app.analyzers.models import MagicByteResult


_MAGIC_SIGNATURES: tuple[tuple[bytes, str, set[str], bool], ...] = (
    (b"MZ", "pe_executable", {"exe", "dll", "scr", "cpl", "ocx", "sys", "com"}, True),
    (b"\x7fELF", "elf_binary", {"elf", "so", "bin", "out"}, True),
    (b"\xca\xfe\xba\xbe", "macho_or_java_class", {"class", "dylib", "app"}, True),
    (b"\xfe\xed\xfa\xce", "macho_binary", {"dylib", "o", "bin"}, True),
    (b"\xfe\xed\xfa\xcf", "macho_64_binary", {"dylib", "o", "bin"}, True),
    (b"%PDF-", "pdf_document", {"pdf"}, False),
    (b"PK\x03\x04", "zip_or_ooxml", {"zip", "docx", "xlsx", "pptx", "docm", "xlsm", "jar", "apk"}, False),
    (b"PK\x05\x06", "zip_empty", {"zip"}, False),
    (b"{\\rtf", "rtf_document", {"rtf"}, False),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2_compound", {"doc", "xls", "ppt", "msi"}, False),
    (b"Rar!\x1a\x07", "rar_archive", {"rar"}, False),
    (b"\x1f\x8b\x08", "gzip_archive", {"gz", "tgz"}, False),
    (b"\x89PNG\r\n\x1a\n", "png_image", {"png"}, False),
    (b"\xff\xd8\xff", "jpeg_image", {"jpg", "jpeg"}, False),
)


def inspect_magic_bytes(filename: str, payload: bytes) -> MagicByteResult:
    """Compare a claimed filename extension against leading magic bytes without executing payloads."""
    suffix = PurePosixPath(filename.replace("\\", "/")).suffix.lower().lstrip(".")
    head = payload[:32]
    stripped_head = head.lstrip()

    detected = "unknown_or_text"
    expected_exts: set[str] = set()
    is_exec = False

    for sig, fmt, exts, exec_flag in _MAGIC_SIGNATURES:
        if head.startswith(sig):
            detected = fmt
            expected_exts = exts
            is_exec = exec_flag
            break

    if detected == "unknown_or_text" and stripped_head.lower().startswith((b"<html", b"<!doctype html", b"<script", b"<svg")):
        detected = "html_or_script_markup"
        expected_exts = {"html", "htm", "svg"}

    is_mismatch = bool(suffix and expected_exts and suffix not in expected_exts)
    if is_exec:
        details = f"Executable binary magic header ({detected}) detected under '.{suffix or 'none'}' extension."
    elif is_mismatch:
        details = f"Extension '.{suffix}' conflicts with detected file signature ({detected})."
    else:
        details = f"Signature '{detected}' aligns with '.{suffix or 'none'}'."

    return MagicByteResult(
        claimed_extension=suffix or "none",
        detected_format=detected,
        is_executable_signature=is_exec,
        is_mismatch=is_mismatch,
        details=details,
    )
