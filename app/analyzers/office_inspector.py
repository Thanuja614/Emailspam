"""Static Office OOXML macro, external template relationship, and RTF OLE object scanner."""

from __future__ import annotations

import io
import re
import zipfile

from app.analyzers.models import OfficeInspectionResult


_EXTERNAL_REL_RE = re.compile(rb'(?is)TargetMode\s*=\s*["\']External["\']')
_RTF_THREAT_RE = re.compile(rb"(?i)\\(?:objdata|objupdate|objautlink|objclass)|OLE2Link|Equation\.3")
_OFFICE_XML_PREFIXES = ("word/", "xl/", "ppt/")


def inspect_office_container(payload: bytes) -> OfficeInspectionResult:
    """Inspect OOXML ZIP archives or RTF streams statically for VBA macros and remote lures."""
    if not payload:
        return OfficeInspectionResult()

    if payload.lstrip()[:8].lower().startswith(b"{\\rtf"):
        matches = [m.group(0).decode("latin-1", errors="replace") for m in _RTF_THREAT_RE.finditer(payload[:1_048_576])]
        unique_inds = list(dict.fromkeys(matches))
        return OfficeInspectionResult(
            is_office_container=True,
            has_rtf_embedded_object=bool(unique_inds),
            indicators=unique_inds[:10],
        )

    if not payload[:4].startswith(b"PK\x03\x04"):
        return OfficeInspectionResult()

    try:
        with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
            names = zf.namelist()
            is_ooxml = any(n.lower().startswith(_OFFICE_XML_PREFIXES) or n == "[Content_Types].xml" for n in names)
            if not is_ooxml:
                return OfficeInspectionResult()

            has_vba = False
            has_external_rel = False
            indicators: list[str] = []

            for name in names:
                low = name.lower()
                if low.endswith("vbaproject.bin"):
                    has_vba = True
                    indicators.append(f"vba:{name}")
                elif low.endswith(".rels"):
                    info = zf.getinfo(name)
                    if info.file_size <= 512 * 1024:
                        rel_bytes = zf.read(name)
                        if _EXTERNAL_REL_RE.search(rel_bytes):
                            has_external_rel = True
                            indicators.append(f"external_rel:{name}")
    except (zipfile.BadZipFile, OSError):
        return OfficeInspectionResult()

    return OfficeInspectionResult(
        is_office_container=True,
        has_vba_macro_project=has_vba,
        has_external_relationship=has_external_rel,
        indicators=indicators[:15],
    )
