"""Slack/Microsoft Teams Block-Kit style defanged alert card formatter (pure offline JSON)."""

from __future__ import annotations

from app.schemas.analysis import EmailAnalysisDetailOut
from app.security.sanitizer import defang_url


def format_slack_alert_card(detail: EmailAnalysisDetailOut) -> dict[str, object]:
    """Build a defanged ChatOps Block-Kit alert card payload safe against auto-linkification."""
    safe_sender = defang_url(detail.sender_email) if detail.sender_email else "unknown"
    safe_subject = detail.subject.replace("<", "&lt;").replace(">", "&gt;")[:140]
    top_urls = ", ".join(u.defanged_url for u in detail.urls[:3]) or "none"

    return {
        "text": f"[{detail.risk_level}] {safe_subject} (score={detail.composite_risk_score:.1f}/100)",
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"SentinelMail Alert: {detail.risk_level}",
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Risk Score:*\n`{detail.composite_risk_score:.1f}/100`"},
                    {"type": "mrkdwn", "text": f"*ML Prediction:*\n`{detail.ml_prediction}` (`{detail.ml_confidence:.1f}%`)"},
                    {"type": "mrkdwn", "text": f"*Sender:*\n`{safe_sender}`"},
                    {"type": "mrkdwn", "text": f"*Analysis UUID:*\n`{detail.analysis_uuid}`"},
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Subject:* {safe_subject}\n*Defanged URLs:* `{top_urls}`",
                },
            },
        ],
    }
