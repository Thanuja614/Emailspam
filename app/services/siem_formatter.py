"""SIEM alert formatter producing sanitized CEF (Common Event Format) and ECS JSON payloads."""

from __future__ import annotations

from app import __version__
from app.schemas.analysis import EmailAnalysisDetailOut
from app.services.risk_scorer import RISK_HIGH, RISK_SUSPICIOUS


def _escape_cef_header(value: str) -> str:
    """Escape backslashes and pipe delimiters per ArcSight CEF header specification."""
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _escape_cef_extension(value: str) -> str:
    """Escape backslashes, equals signs, and newlines inside CEF extension values."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _cef_severity(risk_level: str) -> int:
    if risk_level == RISK_HIGH:
        return 9
    if risk_level == RISK_SUSPICIOUS:
        return 6
    return 2


def format_siem_cef(detail: EmailAnalysisDetailOut) -> str:
    """Render an analyzed email record as a single-line syslog-ready CEF:0 alert."""
    sig_id = "EMAIL_HIGH_RISK" if detail.risk_level == RISK_HIGH else (
        "EMAIL_SUSPICIOUS" if detail.risk_level == RISK_SUSPICIOUS else "EMAIL_CLEARED"
    )
    severity = _cef_severity(detail.risk_level)
    defanged_urls = ",".join(u.defanged_url for u in detail.urls[:5]) or "none"

    ext_pairs = [
        ("externalId", detail.analysis_uuid),
        ("suser", detail.sender_email or "unknown"),
        ("msg", detail.subject[:200]),
        ("cs1Label", "RiskLevel"),
        ("cs1", detail.risk_level),
        ("cfp1Label", "CompositeRiskScore"),
        ("cfp1", f"{detail.composite_risk_score:.1f}"),
        ("cs2Label", "MLPrediction"),
        ("cs2", f"{detail.ml_prediction}:{detail.ml_spam_probability * 100:.1f}%"),
        ("cs3Label", "AuthResults"),
        ("cs3", f"SPF={detail.auth_spf};DKIM={detail.auth_dkim};DMARC={detail.auth_dmarc}"),
        ("cs4Label", "DefangedURLs"),
        ("cs4", defanged_urls[:400]),
        ("fileHash", detail.content_sha256),
    ]
    ext_str = " ".join(f"{k}={_escape_cef_extension(v)}" for k, v in ext_pairs)
    return (
        f"CEF:0|SentinelMail|EmailThreatDetector|{_escape_cef_header(__version__)}|"
        f"{_escape_cef_header(sig_id)}|{_escape_cef_header(detail.risk_level)}|{severity}|{ext_str}"
    )


def format_siem_alert_bundle(detail: EmailAnalysisDetailOut) -> dict[str, object]:
    """Build structured Elastic-style SIEM JSON alert bundle paired with CEF line."""
    return {
        "schema": "sentinelmail-siem-alert-v1",
        "event": {
            "id": detail.analysis_uuid,
            "kind": "alert" if detail.risk_level != "Safe / Low Risk" else "event",
            "category": ["email", "intrusion_detection"],
            "severity": _cef_severity(detail.risk_level),
            "created": detail.created_at.isoformat(),
        },
        "email": {
            "from": detail.sender_email,
            "sender_domain": detail.sender_domain,
            "reply_to": detail.reply_to_email,
            "subject": detail.subject,
            "auth": {
                "spf": detail.auth_spf,
                "dkim": detail.auth_dkim,
                "dmarc": detail.auth_dmarc,
            },
            "content_sha256": detail.content_sha256,
        },
        "threat": {
            "risk_level": detail.risk_level,
            "composite_risk_score": detail.composite_risk_score,
            "ml_prediction": detail.ml_prediction,
            "ml_spam_probability": detail.ml_spam_probability,
            "ml_confidence": detail.ml_confidence,
            "security_certainty": detail.security_certainty,
            "defanged_urls": [u.defanged_url for u in detail.urls],
            "attachment_sha256s": [a.sha256_digest for a in detail.attachments],
            "signal_indicators": [s.indicator_name for s in detail.signals],
        },
        "cef_syslog": format_siem_cef(detail),
    }
