"""API tests for dashboard summary, filtered history, CSV/JSON exports, deletion, and contact."""

from __future__ import annotations

import csv
import io

import pytest
from fastapi.testclient import TestClient

from tests.conftest import create_and_login_user


pytestmark = pytest.mark.api


def test_dashboard_reports_csv_injection_and_contact_api(client: TestClient) -> None:
    headers = create_and_login_user(client, username="rep_user", email="rep@example.com")

    # Submit an email whose subject starts with a spreadsheet formula payload.
    formula_subject = "=CMD|'/C calc'!A0 Urgent Invoice"
    scan = client.post(
        "/api/v1/analysis/text",
        headers=headers,
        json={
            "subject": formula_subject,
            "sender": "billing@example.org",
            "raw_email": "Please review attached schedule and ignore promotional noise.",
        },
    )
    assert scan.status_code == 201
    uuid_val = scan.json()["analysis_uuid"]

    # Dashboard summary reflects analyzed record
    dash = client.get("/api/v1/dashboard/summary")
    assert dash.status_code == 200
    assert dash.json()["kpis"]["total_analyzed"] == 1
    assert len(dash.json()["daily_trend"]) == 14

    # History filter finds record
    hist = client.get("/api/v1/reports", params={"query": "Invoice"})
    assert hist.status_code == 200
    assert hist.json()["total"] == 1

    # Export CSV neutralizes leading '=' formula trigger
    csv_resp = client.get("/api/v1/reports/export/csv")
    assert csv_resp.status_code == 200
    rows = list(csv.reader(io.StringIO(csv_resp.text)))
    assert len(rows) == 2
    assert rows[1][5].startswith("'=")

    # JSON export returns structured bundle
    json_resp = client.get(f"/api/v1/reports/{uuid_val}/export/json")
    assert json_resp.status_code == 200
    assert json_resp.json()["analysis_uuid"] == uuid_val

    # Markdown export returns standalone defanged forensic report
    md_resp = client.get(f"/api/v1/reports/{uuid_val}/export/markdown")
    assert md_resp.status_code == 200
    assert "# SentinelMail Forensic Email Report" in md_resp.text
    assert uuid_val in md_resp.text

    # SIEM export returns CEF syslog string and ECS-style bundle
    siem_resp = client.get(f"/api/v1/reports/{uuid_val}/export/siem")
    assert siem_resp.status_code == 200
    siem_data = siem_resp.json()
    assert siem_data["schema"] == "sentinelmail-siem-alert-v1"
    assert siem_data["cef_syslog"].startswith("CEF:0|SentinelMail|EmailThreatDetector|")

    # Delete record requires CSRF and removes row
    del_resp = client.delete(f"/api/v1/reports/{uuid_val}", headers=headers)
    assert del_resp.status_code == 200
    assert client.get(f"/api/v1/reports/{uuid_val}").status_code == 404

    # Contact endpoint persists inquiry
    contact = client.post(
        "/api/v1/contact",
        json={
            "name": "Sam Researcher",
            "email": "sam@example.com",
            "subject": "False positive sample",
            "category": "false_positive",
            "message": "Sharing feedback on a clean internal IT notification email.",
        },
    )
    assert contact.status_code == 201
    assert contact.json()["status"] == "open"


def test_reports_digest_user_scoping_and_domain_breakdown(client: TestClient) -> None:
    """Verify /api/v1/reports/digest aggregates sender domains and stays isolated per user."""
    user_a_headers = create_and_login_user(client, username="digest_a", email="digest_a@example.com")

    for idx in range(2):
        resp = client.post(
            "/api/v1/analysis/text",
            headers=user_a_headers,
            json={
                "sender": "alerts@phish-corp.example",
                "subject": f"Urgent password verification {idx}",
                "raw_email": (
                    "Your account will be suspended within 24 hours. "
                    "Verify your password immediately at http://198.51.100.2/login."
                ),
            },
        )
        assert resp.status_code == 201

    digest_a = client.get("/api/v1/reports/digest", params={"days": 30})
    assert digest_a.status_code == 200
    body_a = digest_a.json()
    assert body_a["days"] == 30
    assert body_a["total_analyzed"] == 2
    assert body_a["average_risk_score"] > 0.0
    assert body_a["top_sender_domains"][0]["sender_domain"] == "phish-corp.example"
    assert body_a["top_sender_domains"][0]["email_count"] == 2
    assert "credential_harvesting" in body_a["top_threat_categories"]

    # Switch to a second user; digest must not leak User A's records
    client.post("/api/v1/auth/logout", headers=user_a_headers)
    create_and_login_user(client, username="digest_b", email="digest_b@example.com")
    digest_b = client.get("/api/v1/reports/digest", params={"days": 30})
    assert digest_b.status_code == 200
    assert digest_b.json()["total_analyzed"] == 0
    assert digest_b.json()["top_sender_domains"] == []
