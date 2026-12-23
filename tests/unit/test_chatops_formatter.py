"""Unit tests for defanged ChatOps alert card formatter."""

from __future__ import annotations

import pytest

from app.exporters.chatops_formatter import format_slack_alert_card
from tests.unit.test_sigma_exporter import _make_detail


pytestmark = pytest.mark.unit


def test_chatops_card_defangs_sender_urls_and_escapes_angle_brackets() -> None:
    """Verify Slack Block-Kit payload neutralizes clickable URLs and HTML brackets."""
    detail = _make_detail().model_copy(update={"subject": "<Urgent> verify now"})
    card = format_slack_alert_card(detail)
    assert card["text"].startswith("[High Risk / Potential Phishing]")
    assert len(card["blocks"]) == 3
    body_text = str(card["blocks"])
    assert "spoof-bank[.]example" in body_text
    assert "hxxps://bad-login[.]example/auth" in body_text
    assert "<Urgent>" not in body_text
    assert "&lt;Urgent&gt;" in body_text
