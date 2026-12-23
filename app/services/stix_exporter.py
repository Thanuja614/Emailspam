"""Deterministic STIX 2.1 JSON bundle serializer for SIEM and Threat Intel Platforms."""

from __future__ import annotations

import uuid
from datetime import timezone

from app.schemas.analysis import EmailAnalysisDetailOut
from app.schemas.threat_intel import IocEntryOut, StixBundleOut, StixObjectOut
from app.services.ioc_extractor import extract_threat_intel_feed


_STIX_NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")


def _stix_id(sdo_type: str, seed: str) -> str:
    """Derive a reproducible UUIDv5 STIX identifier so repeated exports stay idempotent."""
    return f"{sdo_type}--{uuid.uuid5(_STIX_NAMESPACE, f'{sdo_type}:{seed}')}"


def _escape_stix_pattern_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _build_stix_pattern(ioc: IocEntryOut) -> str:
    safe_val = _escape_stix_pattern_literal(ioc.value)
    if ioc.ioc_type == "url":
        return f"[url:value = '{safe_val}']"
    if ioc.ioc_type == "domain":
        return f"[domain-name:value = '{safe_val}']"
    if ioc.ioc_type == "ipv4":
        return f"[ipv4-addr:value = '{safe_val}']"
    return f"[file:hashes.'SHA-256' = '{safe_val}']"


def build_stix_bundle(detail: EmailAnalysisDetailOut) -> StixBundleOut:
    """Convert an analyzed email report and its observables into a STIX 2.1 Bundle DTO."""
    feed = extract_threat_intel_feed(detail)
    ts = detail.created_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    objects: list[StixObjectOut] = [
        StixObjectOut(
            type="identity",
            id=_stix_id("identity", "sentinelmail-detector"),
            created=ts,
            modified=ts,
            name="SentinelMail Email Threat Detector",
            description="Automated email spam, phishing, and forensic extraction engine.",
        )
    ]

    all_iocs = feed.urls + feed.domains + feed.ipv4_addresses + feed.file_hashes
    for ioc in all_iocs:
        objects.append(
            StixObjectOut(
                type="indicator",
                id=_stix_id("indicator", f"{feed.analysis_uuid}:{ioc.ioc_type}:{ioc.value}"),
                created=ts,
                modified=ts,
                name=f"Email {ioc.ioc_type.upper()}: {ioc.defanged_value}",
                description=ioc.context,
                pattern=_build_stix_pattern(ioc),
                pattern_type="stix",
                valid_from=ts,
                labels=["phishing-indicator", ioc.ioc_type, feed.risk_level],
            )
        )

    for tech in feed.mitre_techniques:
        objects.append(
            StixObjectOut(
                type="attack-pattern",
                id=_stix_id("attack-pattern", f"{feed.analysis_uuid}:{tech.technique_id}"),
                created=ts,
                modified=ts,
                name=f"{tech.technique_id} - {tech.name}",
                description=f"[{tech.tactic}] {tech.evidence}",
                external_references=[
                    {
                        "source_name": "mitre-attack",
                        "external_id": tech.technique_id,
                    }
                ],
            )
        )

    return StixBundleOut(
        id=_stix_id("bundle", feed.analysis_uuid),
        objects=objects,
    )
