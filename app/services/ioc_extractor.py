"""Deterministic Indicator of Compromise (IOC) extraction and MITRE ATT&CK attribution."""

from __future__ import annotations

import ipaddress
import re

from app.schemas.analysis import EmailAnalysisDetailOut
from app.schemas.threat_intel import IocEntryOut, MitreTechniqueOut, ThreatIntelFeedOut
from app.security.sanitizer import defang_url


def _refang_for_stix(defanged: str) -> str:
    """Restore canonical scheme/dots from stored defanged notation strictly for static STIX strings."""
    cleaned = defanged.replace("[.]", ".")
    cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.I)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.I)
    return cleaned


def _is_ipv4(host: str) -> bool:
    try:
        ipaddress.IPv4Address(host.strip())
        return True
    except ValueError:
        return False


def _infer_mitre_techniques(detail: EmailAnalysisDetailOut) -> list[MitreTechniqueOut]:
    """Map observed email forensic artifacts and threat signals to MITRE ATT&CK techniques."""
    techniques: list[MitreTechniqueOut] = []
    categories = {sig.category for sig in detail.signals}

    if detail.urls and (
        any(u.risk_score >= 30.0 for u in detail.urls)
        or detail.url_risk_score >= 30.0
    ):
        techniques.append(
            MitreTechniqueOut(
                technique_id="T1566.002",
                name="Phishing: Spearphishing Link",
                tactic="Initial Access",
                evidence=f"{len(detail.urls)} link observable(s), aggregate URL risk {detail.url_risk_score:.1f}/100",
            )
        )

    if any(att.is_executable_risk or att.has_double_extension or att.risk_score >= 40.0 for att in detail.attachments):
        flagged = [att.filename for att in detail.attachments if att.risk_score >= 40.0]
        techniques.append(
            MitreTechniqueOut(
                technique_id="T1566.001",
                name="Phishing: Spearphishing Attachment",
                tactic="Initial Access",
                evidence=f"Flagged attachment(s): {', '.join(flagged[:3])}",
            )
        )

    if {"bec_financial_fraud", "header_auth_failure", "brand_impersonation"} & categories or detail.auth_dmarc == "fail":
        techniques.append(
            MitreTechniqueOut(
                technique_id="T1656",
                name="Impersonation",
                tactic="Defense Evasion",
                evidence="Sender authentication failure, reply-to mismatch, or brand/executive pretext.",
            )
        )

    if "credential_harvesting" in categories:
        techniques.append(
            MitreTechniqueOut(
                technique_id="T1598",
                name="Phishing for Information",
                tactic="Reconnaissance",
                evidence="Body language solicits passwords, OTP/MFA passcodes, or banking credentials.",
            )
        )

    if "obfuscation" in categories or any(u.is_punycode for u in detail.urls):
        techniques.append(
            MitreTechniqueOut(
                technique_id="T1027",
                name="Obfuscated Files or Information",
                tactic="Defense Evasion",
                evidence="Detected zero-width Unicode smuggling, hidden CSS lures, or IDN punycode hostnames.",
            )
        )

    return techniques


def extract_threat_intel_feed(detail: EmailAnalysisDetailOut) -> ThreatIntelFeedOut:
    """Extract deduplicated URL, domain, IPv4, SHA-256, and MITRE IOCs from one analysis report."""
    urls_map: dict[str, IocEntryOut] = {}
    domains_map: dict[str, IocEntryOut] = {}
    ips_map: dict[str, IocEntryOut] = {}
    hashes_map: dict[str, IocEntryOut] = {}

    # Capture suspicious sender domain as an infrastructure observable when elevated risk is present.
    sender_dom = (detail.sender_domain or "").strip().lower()
    if sender_dom and (detail.sender_risk_score >= 25.0 or detail.composite_risk_score >= 50.0):
        domains_map[sender_dom] = IocEntryOut(
            ioc_type="domain",
            value=sender_dom,
            defanged_value=defang_url(sender_dom),
            confidence_score=min(100.0, round(max(detail.sender_risk_score, detail.composite_risk_score), 1)),
            context=f"Email From domain ({detail.auth_dmarc} DMARC)",
        )

    for url_item in detail.urls:
        raw_refanged = _refang_for_stix(url_item.defanged_url)
        urls_map.setdefault(
            raw_refanged,
            IocEntryOut(
                ioc_type="url",
                value=raw_refanged,
                defanged_value=url_item.defanged_url,
                confidence_score=min(100.0, round(url_item.risk_score, 1)),
                context="; ".join(url_item.reasons) or "Extracted URL observable",
            ),
        )

        host = (url_item.domain or "").strip().lower()
        if url_item.is_ip_literal or (host and _is_ipv4(host)):
            ips_map.setdefault(
                host,
                IocEntryOut(
                    ioc_type="ipv4",
                    value=host,
                    defanged_value=defang_url(host),
                    confidence_score=min(100.0, round(max(url_item.risk_score, 65.0), 1)),
                    context="Direct IPv4 literal embedded in link",
                ),
            )
        elif host:
            domains_map.setdefault(
                host,
                IocEntryOut(
                    ioc_type="domain",
                    value=host,
                    defanged_value=defang_url(host),
                    confidence_score=min(100.0, round(url_item.risk_score, 1)),
                    context="Hostname extracted from embedded URL",
                ),
            )

    for att in detail.attachments:
        digest = (att.sha256_digest or "").strip().lower()
        if digest:
            hashes_map.setdefault(
                digest,
                IocEntryOut(
                    ioc_type="sha256",
                    value=digest,
                    defanged_value=digest,
                    confidence_score=min(100.0, round(max(att.risk_score, 20.0), 1)),
                    context=f"Attachment '{att.filename}' ({att.content_type}, {att.size_bytes} bytes)",
                ),
            )

    urls = sorted(urls_map.values(), key=lambda x: (-x.confidence_score, x.value))
    domains = sorted(domains_map.values(), key=lambda x: (-x.confidence_score, x.value))
    ipv4s = sorted(ips_map.values(), key=lambda x: (-x.confidence_score, x.value))
    hashes = sorted(hashes_map.values(), key=lambda x: (-x.confidence_score, x.value))
    mitre = _infer_mitre_techniques(detail)

    total = len(urls) + len(domains) + len(ipv4s) + len(hashes)
    return ThreatIntelFeedOut(
        analysis_uuid=detail.analysis_uuid,
        generated_at=detail.created_at,
        risk_level=detail.risk_level,
        composite_risk_score=detail.composite_risk_score,
        total_iocs=total,
        urls=urls,
        domains=domains,
        ipv4_addresses=ipv4s,
        file_hashes=hashes,
        mitre_techniques=mitre,
    )
