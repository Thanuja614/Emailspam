"""OASIS SARIF 2.1.0 security report formatter for DevSecOps & GitHub Security ingestion."""

from __future__ import annotations

from app import __version__
from app.schemas.analysis import EmailAnalysisDetailOut
from app.services.risk_scorer import RISK_HIGH, RISK_SUSPICIOUS


def _sarif_level(severity: str) -> str:
    low = severity.lower()
    if low in {"critical", "high"}:
        return "error"
    if low == "medium":
        return "warning"
    return "note"


def generate_sarif_report(detail: EmailAnalysisDetailOut) -> dict[str, object]:
    """Convert triggered threat signals and risky observables into SARIF 2.1.0 JSON."""
    artifact_uri = detail.source_filename or f"pasted-email-{detail.analysis_uuid[:8]}.eml"
    rules_map: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for sig in detail.signals:
        rule_id = f"SENTINEL-{sig.indicator_name.upper()}"
        rules_map.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": sig.indicator_name,
                "shortDescription": {"text": sig.category},
                "fullDescription": {"text": sig.explanation},
                "defaultConfiguration": {"level": _sarif_level(sig.severity)},
            },
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(sig.severity),
                "message": {"text": f"{sig.explanation} (Evidence: {sig.matched_excerpt})"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}],
            }
        )

    if not results and detail.risk_level in {RISK_HIGH, RISK_SUSPICIOUS}:
        rule_id = "SENTINEL-COMPOSITE-RISK"
        rules_map[rule_id] = {
            "id": rule_id,
            "name": "CompositeEmailRisk",
            "shortDescription": {"text": detail.risk_level},
        }
        results.append(
            {
                "ruleId": rule_id,
                "level": "error" if detail.risk_level == RISK_HIGH else "warning",
                "message": {"text": detail.executive_summary or detail.risk_level},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SentinelMail",
                        "version": __version__,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
                "properties": {
                    "analysisUuid": detail.analysis_uuid,
                    "compositeRiskScore": detail.composite_risk_score,
                    "riskLevel": detail.risk_level,
                    "mlPrediction": detail.ml_prediction,
                },
            }
        ],
    }
