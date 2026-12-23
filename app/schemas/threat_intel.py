"""Pydantic schemas for extracted Indicators of Compromise (IOCs) and STIX 2.1 bundles."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class IocEntryOut(BaseModel):
    """Normalized observable extracted statically from an analyzed email."""

    ioc_type: Literal["url", "domain", "ipv4", "sha256"]
    value: str
    defanged_value: str
    confidence_score: float = Field(ge=0.0, le=100.0)
    context: str


class MitreTechniqueOut(BaseModel):
    """MITRE ATT&CK Enterprise technique attribution inferred from observed indicators."""

    technique_id: str
    name: str
    tactic: str
    evidence: str


class ThreatIntelFeedOut(BaseModel):
    """Structured IOC and MITRE ATT&CK intelligence feed for one email analysis."""

    schema_version: str = "sentinelmail-ioc-feed-v1"
    analysis_uuid: str
    generated_at: datetime
    risk_level: str
    composite_risk_score: float
    total_iocs: int
    urls: list[IocEntryOut] = Field(default_factory=list)
    domains: list[IocEntryOut] = Field(default_factory=list)
    ipv4_addresses: list[IocEntryOut] = Field(default_factory=list)
    file_hashes: list[IocEntryOut] = Field(default_factory=list)
    mitre_techniques: list[MitreTechniqueOut] = Field(default_factory=list)


class StixObjectOut(BaseModel):
    """Subset of STIX 2.1 SDO properties for indicators, identities, and attack patterns."""

    type: str
    spec_version: str = "2.1"
    id: str
    created: str
    modified: str
    name: str
    description: str = ""
    pattern: str | None = None
    pattern_type: str | None = None
    valid_from: str | None = None
    labels: list[str] = Field(default_factory=list)
    external_references: list[dict[str, str]] = Field(default_factory=list)


class StixBundleOut(BaseModel):
    """STIX 2.1 top-level bundle envelope compatible with SOAR and TIP ingestion."""

    type: Literal["bundle"] = "bundle"
    id: str
    objects: list[StixObjectOut] = Field(default_factory=list)
