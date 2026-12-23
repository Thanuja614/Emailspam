"""Prioritized SOC incident response playbook generator driven by observed threat signals."""

from __future__ import annotations

from pydantic import BaseModel, Field

from app.schemas.analysis import EmailAnalysisDetailOut
from app.services.risk_scorer import RISK_HIGH, RISK_SUSPICIOUS


class PlaybookStep(BaseModel):
    """Single actionable containment, eradication, or hardening step for SOC responders."""

    order: int
    phase: str  # "Containment" | "Eradication" | "Investigation" | "Hardening"
    priority: str  # "P1" | "P2" | "P3"
    action: str
    rationale: str


class IncidentPlaybook(BaseModel):
    """Structured incident response runbook tailored to an analyzed message."""

    analysis_uuid: str
    severity_band: str
    requires_escalation: bool
    summary: str
    steps: list[PlaybookStep] = Field(default_factory=list)


def generate_incident_playbook(detail: EmailAnalysisDetailOut) -> IncidentPlaybook:
    """Synthesize concrete IR steps matching observed URL, attachment, auth, and BEC signals."""
    categories = {sig.category for sig in detail.signals}
    steps: list[PlaybookStep] = []

    def _add(phase: str, priority: str, action: str, rationale: str) -> None:
        steps.append(
            PlaybookStep(
                order=len(steps) + 1,
                phase=phase,
                priority=priority,
                action=action,
                rationale=rationale,
            )
        )

    is_high = detail.risk_level == RISK_HIGH
    is_med = detail.risk_level == RISK_SUSPICIOUS

    if is_high or is_med:
        _add(
            "Containment",
            "P1" if is_high else "P2",
            "Quarantine message across all recipient mailboxes matching content SHA-256.",
            f"Isolate message fingerprint {detail.content_sha256[:16]}... before additional user clicks.",
        )

    if any(att.is_executable_risk or att.has_double_extension or att.risk_score >= 40.0 for att in detail.attachments):
        flagged_names = ", ".join(att.filename for att in detail.attachments if att.risk_score >= 40.0)
        _add(
            "Containment",
            "P1",
            "Block attachment SHA-256 hashes at EDR / endpoint gateway and prohibit execution.",
            f"High-risk attachment payload detected ({flagged_names}). Never execute outside isolated sandbox.",
        )

    if detail.urls and (detail.url_risk_score >= 30.0 or is_high):
        sample_domains = ", ".join(dict.fromkeys(u.domain for u in detail.urls if u.domain)) or "extracted targets"
        _add(
            "Containment",
            "P1" if is_high else "P2",
            f"Sinkhole or block destination domains ({sample_domains}) in secure web gateway / DNS filter.",
            "Prevents credential submission or follow-on payload retrieval from suspicious URLs.",
        )

    if "credential_harvesting" in categories:
        _add(
            "Eradication",
            "P1",
            "Revoke active SSO/OAuth sessions and force MFA credential rotation for targeted recipients.",
            "Email solicits passwords or OTP/MFA tokens; assume credential exposure if opened.",
        )

    if "bec_financial_fraud" in categories:
        _add(
            "Investigation",
            "P1",
            "Freeze pending wire transfers/invoice changes and verify payment requests via out-of-band voice callback.",
            "Financial diversion / BEC pretext language detected in message body.",
        )

    if detail.auth_dmarc == "fail" or "header_auth_failure" in categories:
        _add(
            "Hardening",
            "P2",
            f"Verify sender-domain DMARC enforcement and inspect mail gateway SPF/DKIM rejection logs for '{detail.sender_domain or 'sender'}'.",
            f"Sender authentication failures observed (SPF={detail.auth_spf}, DKIM={detail.auth_dkim}, DMARC={detail.auth_dmarc}).",
        )

    if not steps:
        _add(
            "Investigation",
            "P3",
            "Archive analysis record; no automated quarantine actions required unless user reports an anomaly.",
            f"Composite risk scored {detail.composite_risk_score:.1f}/100 ({detail.risk_level}).",
        )

    return IncidentPlaybook(
        analysis_uuid=detail.analysis_uuid,
        severity_band="critical" if is_high else ("moderate" if is_med else "informational"),
        requires_escalation=is_high or ("credential_harvesting" in categories) or ("bec_financial_fraud" in categories),
        summary=f"Generated {len(steps)} prioritized response step(s) for verdict '{detail.risk_level}'.",
        steps=steps,
    )
