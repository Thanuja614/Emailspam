"""Sigma v1/v2 detection YAML generator for mail-gateway and proxy log hunting."""

from __future__ import annotations

import json
import uuid

from app.schemas.analysis import EmailAnalysisDetailOut
from app.services.risk_scorer import RISK_HIGH, RISK_SUSPICIOUS


_SIGMA_NS = uuid.UUID("7f3b5c40-2a1d-4d69-b53b-8e4c9f8b2f10")


def _yaml_scalar(value: str) -> str:
    """Serialize a scalar string cleanly via JSON quoting (valid YAML 1.2 string syntax)."""
    return json.dumps(str(value).replace("\r", " ").replace("\n", " ").strip())


def generate_sigma_yaml(detail: EmailAnalysisDetailOut) -> str:
    """Synthesize a Sigma YAML rule matching suspicious email subjects, senders, and domains."""
    rule_uuid = str(uuid.uuid5(_SIGMA_NS, detail.analysis_uuid))
    if detail.risk_level == RISK_HIGH:
        level = "high"
    elif detail.risk_level == RISK_SUSPICIOUS:
        level = "medium"
    else:
        level = "low"

    domains = list(
        dict.fromkeys(
            [d.lower() for d in ([detail.sender_domain] + [u.domain for u in detail.urls]) if d]
        )
    )[:10]
    hashes = [att.sha256_digest for att in detail.attachments if att.sha256_digest][:5]

    lines = [
        f"title: {_yaml_scalar(f'SentinelMail Phishing Indicator ({detail.analysis_uuid[:8]})')}",
        f"id: {rule_uuid}",
        "status: experimental",
        f"description: {_yaml_scalar(detail.executive_summary or 'Auto-generated email threat detection rule.')}",
        "author: SentinelMail Analyzer",
        f"date: {detail.created_at.strftime('%Y-%m-%d')}",
        "tags:",
        "  - attack.initial_access",
        "  - attack.t1566",
        "logsource:",
        "  category: email_gateway",
        "  product: mail_security",
        "detection:",
        "  selection_subject:",
        f"    email.subject|contains: {_yaml_scalar(detail.subject[:120])}",
    ]

    condition_parts = ["selection_subject"]
    if domains:
        lines.append("  selection_domains:")
        lines.append("    destination.domain:")
        for dom in domains:
            lines.append(f"      - {_yaml_scalar(dom)}")
        condition_parts.append("selection_domains")

    if hashes:
        lines.append("  selection_hashes:")
        lines.append("    file.hash.sha256:")
        for hval in hashes:
            lines.append(f"      - {_yaml_scalar(hval)}")
        condition_parts.append("selection_hashes")

    lines.extend(
        [
            f"  condition: {' or '.join(condition_parts)}",
            "falsepositives:",
            "  - Verified legitimate correspondence sharing identical vendor keywords",
            f"level: {level}",
            "",
        ]
    )
    return "\n".join(lines)
