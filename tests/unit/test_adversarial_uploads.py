"""Adversarial fuzz-style unit tests for attachment magic bytes, ZIP archives, and RLO masks."""

from __future__ import annotations

import io
import zipfile

import pytest

from app.analyzers.archive_inspector import inspect_zip_manifest
from app.analyzers.magic_bytes import inspect_magic_bytes
from app.forensics.smuggling_detector import detect_rlo_filename


pytestmark = pytest.mark.unit


def test_corrupt_zip_polyglot_and_empty_inputs_never_crash() -> None:
    """Verify malformed ZIP headers, ELF masquerades, and extreme strings return safe DTOs."""
    malformed_zip = b"PK\x03\x04corrupted-central-directory-bytes"
    res = inspect_zip_manifest(malformed_zip)
    assert res.is_archive is True
    assert "<corrupt-or-malformed-zip-directory>" in res.flagged_members

    elf_disguised = inspect_magic_bytes("avatar.jpg", b"\x7fELF\x02\x01\x01\x00")
    assert elf_disguised.is_executable_signature is True
    assert elf_disguised.is_mismatch is True

    empty_sig = inspect_magic_bytes("", b"")
    assert empty_sig.claimed_extension == "none"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("sub/archive.7z", b"7z-nested-stub")
    nested = inspect_zip_manifest(buf.getvalue())
    assert nested.contains_nested_archive is True

    rlo = detect_rlo_filename("salary_bonus\u202ecod.scr")
    assert rlo is not None and rlo.severity == "critical"
