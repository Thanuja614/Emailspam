"""Pydantic DTOs for static non-executing attachment analysis engines."""

from __future__ import annotations

from pydantic import BaseModel, Field


class MagicByteResult(BaseModel):
    """Result of comparing claimed file extension against raw leading magic bytes."""

    claimed_extension: str
    detected_format: str
    is_executable_signature: bool = False
    is_mismatch: bool = False
    details: str = ""


class ArchiveInspectionResult(BaseModel):
    """Passive ZIP manifest inspection findings without writing or extracting entries."""

    is_archive: bool = False
    entry_count: int = 0
    total_uncompressed_bytes: int = 0
    compression_ratio: float = 0.0
    is_zip_bomb_suspect: bool = False
    contains_executable_member: bool = False
    contains_nested_archive: bool = False
    flagged_members: list[str] = Field(default_factory=list)


class PdfInspectionResult(BaseModel):
    """Static PDF structural keyword scan without rendering or decoding streams."""

    is_pdf: bool = False
    has_javascript: bool = False
    has_open_action: bool = False
    has_launch_action: bool = False
    has_embedded_file: bool = False
    uri_marker_count: int = 0
    triggered_keywords: list[str] = Field(default_factory=list)


class OfficeInspectionResult(BaseModel):
    """Static OOXML/RTF macro and remote-template inspection findings."""

    is_office_container: bool = False
    has_vba_macro_project: bool = False
    has_external_relationship: bool = False
    has_rtf_embedded_object: bool = False
    indicators: list[str] = Field(default_factory=list)


class StaticAttachmentTriageOut(BaseModel):
    """Consolidated non-executing static triage report for an uploaded attachment."""

    filename: str
    size_bytes: int
    sha256_digest: str
    risk_score: float = Field(ge=0.0, le=100.0)
    risk_verdict: str
    magic_bytes: MagicByteResult
    archive: ArchiveInspectionResult
    pdf: PdfInspectionResult
    office: OfficeInspectionResult
    warnings: list[str] = Field(default_factory=list)
