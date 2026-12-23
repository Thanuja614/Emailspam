"""Passive in-memory ZIP central-directory inspector (zero extraction or disk writes)."""

from __future__ import annotations

import io
import zipfile

from app.analyzers.models import ArchiveInspectionResult


_EXEC_MEMBER_SUFFIXES = (
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".hta", ".msi", ".dll", ".lnk", ".iso", ".img",
)
_ARCHIVE_SUFFIXES = (".zip", ".rar", ".7z", ".gz", ".tar", ".tgz")

MAX_SAFE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB decompressed ceiling
MAX_SAFE_COMPRESSION_RATIO = 50.0


def inspect_zip_manifest(payload: bytes) -> ArchiveInspectionResult:
    """Read ZIP central-directory metadata in memory and detect executables, nested archives, or bomb ratios."""
    if not payload or not payload[:4].startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return ArchiveInspectionResult(is_archive=False)

    try:
        with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
            infos = zf.infolist()
    except (zipfile.BadZipFile, OSError):
        return ArchiveInspectionResult(
            is_archive=True,
            flagged_members=["<corrupt-or-malformed-zip-directory>"],
        )

    total_uncompressed = 0
    contains_exec = False
    contains_nested = False
    flagged: list[str] = []

    for info in infos:
        total_uncompressed += max(0, int(info.file_size))
        name = info.filename
        low = name.lower()
        if ".." in name.replace("\\", "/").split("/"):
            flagged.append(f"traversal:{name[:60]}")
        if low.endswith(_EXEC_MEMBER_SUFFIXES):
            contains_exec = True
            flagged.append(f"exec:{name[:60]}")
        elif low.endswith(_ARCHIVE_SUFFIXES):
            contains_nested = True
            flagged.append(f"nested:{name[:60]}")

    compressed_len = max(1, len(payload))
    ratio = round(total_uncompressed / compressed_len, 2)
    is_bomb = (
        total_uncompressed > MAX_SAFE_UNCOMPRESSED_BYTES
        or ratio > MAX_SAFE_COMPRESSION_RATIO
        or len(infos) > 1000
    )

    return ArchiveInspectionResult(
        is_archive=True,
        entry_count=len(infos),
        total_uncompressed_bytes=total_uncompressed,
        compression_ratio=ratio,
        is_zip_bomb_suspect=is_bomb,
        contains_executable_member=contains_exec,
        contains_nested_archive=contains_nested,
        flagged_members=flagged[:25],
    )
