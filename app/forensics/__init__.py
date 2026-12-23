"""Deep static email forensics engines for auth tags, homoglyphs, and HTML smuggling."""

from app.forensics.models import (
    DeepForensicsReport,
    DkimSignatureInfo,
    DmarcRecordInfo,
    HomoglyphFinding,
    SmugglingFinding,
    SpfRecordInfo,
)

__all__ = [
    "DeepForensicsReport",
    "DkimSignatureInfo",
    "DmarcRecordInfo",
    "HomoglyphFinding",
    "SmugglingFinding",
    "SpfRecordInfo",
]
