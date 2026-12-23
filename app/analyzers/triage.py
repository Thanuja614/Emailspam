"""Unified static non-executing attachment triage facade synthesizing all byte-level analyzers."""

from __future__ import annotations

import hashlib

from app.analyzers.archive_inspector import inspect_zip_manifest
from app.analyzers.magic_bytes import inspect_magic_bytes
from app.analyzers.models import StaticAttachmentTriageOut
from app.analyzers.office_inspector import inspect_office_container
from app.analyzers.pdf_inspector import inspect_pdf_keywords
from app.security.sanitizer import sanitize_filename
from app.services.risk_scorer import RISK_HIGH, RISK_SAFE, RISK_SUSPICIOUS


def triage_attachment_bytes(filename: str, payload: bytes) -> StaticAttachmentTriageOut:
    """Inspect uploaded attachment bytes completely in memory with zero execution or disk extraction."""
    safe_name = sanitize_filename(filename, fallback="attachment.bin")
    sha256_hex = hashlib.sha256(payload).hexdigest()

    magic = inspect_magic_bytes(safe_name, payload)
    archive = inspect_zip_manifest(payload)
    pdf = inspect_pdf_keywords(payload)
    office = inspect_office_container(payload)

    score = 0.0
    warnings: list[str] = []

    if magic.is_executable_signature:
        score = max(score, 90.0)
        warnings.append(magic.details)
    elif magic.is_mismatch:
        score += 45.0
        warnings.append(magic.details)

    if archive.is_zip_bomb_suspect:
        score = max(score, 95.0)
        warnings.append(f"Suspicious compression ratio ({archive.compression_ratio}x) suggests ZIP bomb.")
    if archive.contains_executable_member:
        score = max(score, 85.0)
        warnings.append("Archive contains executable/script payload member(s).")
    if archive.contains_nested_archive:
        score += 20.0
        warnings.append("Archive contains nested archive container(s).")

    if pdf.has_javascript or pdf.has_launch_action:
        score = max(score, 85.0)
        warnings.append(f"PDF contains active execution/scripting triggers: {', '.join(pdf.triggered_keywords)}.")
    elif pdf.has_open_action or pdf.has_embedded_file:
        score += 35.0
        warnings.append(f"PDF contains auto-action or embedded objects: {', '.join(pdf.triggered_keywords)}.")

    if office.has_vba_macro_project or office.has_rtf_embedded_object:
        score = max(score, 82.0)
        warnings.append(f"Office/RTF container carries VBA macro or OLE object triggers: {', '.join(office.indicators)}.")
    elif office.has_external_relationship:
        score += 45.0
        warnings.append("OOXML references remote external template/relationship targets.")

    final_score = round(min(100.0, score), 1)
    if final_score >= 65.0:
        verdict = RISK_HIGH
    elif final_score >= 30.0:
        verdict = RISK_SUSPICIOUS
    else:
        verdict = RISK_SAFE

    return StaticAttachmentTriageOut(
        filename=safe_name,
        size_bytes=len(payload),
        sha256_digest=sha256_hex,
        risk_score=final_score,
        risk_verdict=verdict,
        magic_bytes=magic,
        archive=archive,
        pdf=pdf,
        office=office,
        warnings=warnings,
    )
