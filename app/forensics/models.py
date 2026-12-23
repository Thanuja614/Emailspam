"""Pydantic schemas and immutable DTOs for deep static email forensics."""

from __future__ import annotations

from pydantic import BaseModel, Field


class DkimSignatureInfo(BaseModel):
    """Structured representation of parsed DKIM-Signature tag=value header attributes."""

    version: str = ""
    algorithm: str = ""
    signing_domain: str = ""
    selector: str = ""
    canonicalization: str = ""
    signed_headers: list[str] = Field(default_factory=list)
    body_hash_present: bool = False
    weak_algorithm: bool = False
    aligned_with_from: bool = False
    warnings: list[str] = Field(default_factory=list)


class DmarcRecordInfo(BaseModel):
    """Parsed DMARC TXT policy attributes and security posture flags."""

    version: str = ""
    policy: str = ""
    subdomain_policy: str = ""
    percentage: int = 100
    dkim_alignment: str = "r"
    spf_alignment: str = "r"
    has_aggregate_reporting: bool = False
    weaknesses: list[str] = Field(default_factory=list)


class SpfRecordInfo(BaseModel):
    """Parsed SPF TXT policy mechanisms and qualifier posture evaluation."""

    version: str = ""
    mechanisms: list[str] = Field(default_factory=list)
    all_qualifier: str = "missing"  # "-" fail | "~" softfail | "?" neutral | "+" pass | "missing"
    includes_count: int = 0
    is_permissive_wildcard: bool = False
    warnings: list[str] = Field(default_factory=list)


class HomoglyphFinding(BaseModel):
    """Mixed-script confusable or IDN punycode spoofing finding on a domain or label."""

    raw_value: str
    decoded_unicode: str
    latin_skeleton: str
    matched_brand: str | None = None
    mixed_scripts: list[str] = Field(default_factory=list)
    is_punycode: bool = False
    severity: str = "high"
    explanation: str


class SmugglingFinding(BaseModel):
    """Static HTML smuggling, SVG script injection, or Unicode RLO filename spoofing finding."""

    category: str
    indicator: str
    excerpt: str
    severity: str = "high"
    explanation: str


class DeepForensicsReport(BaseModel):
    """Consolidated deep static forensics assessment attached to an analyzed message."""

    analysis_uuid: str
    homoglyph_findings: list[HomoglyphFinding] = Field(default_factory=list)
    smuggling_findings: list[SmugglingFinding] = Field(default_factory=list)
    overall_forensic_flags: int = 0
    risk_notes: list[str] = Field(default_factory=list)
