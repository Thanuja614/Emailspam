"""Static deep attachment forensics engines (magic bytes, archives, PDFs, Office macros)."""

from app.analyzers.models import (
    ArchiveInspectionResult,
    MagicByteResult,
    OfficeInspectionResult,
    PdfInspectionResult,
    StaticAttachmentTriageOut,
)

__all__ = [
    "ArchiveInspectionResult",
    "MagicByteResult",
    "OfficeInspectionResult",
    "PdfInspectionResult",
    "StaticAttachmentTriageOut",
]
