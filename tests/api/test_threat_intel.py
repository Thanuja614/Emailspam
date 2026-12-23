"""API and service tests for IOC threat intelligence feeds and STIX 2.1 export."""

from __future__ import annotations

from email.message import EmailMessage

import pytest

from tests.conftest import create_and_login_user


pytestmark = pytest.mark.api


def test_ioc_feed_stix_bundle_and_ownership_isolation(client) -> None:
    """Verify IOC extraction, MITRE ATT&CK attribution, deterministic STIX 2.1 bundle, and 403 RBAC."""
    owner_headers = create_and_login_user(
        client,
        username="intel_owner",
        email="intel_owner@example.com",
    )

    msg = EmailMessage()
    msg["From"] = "security@micros0ft-alerts.example"
    msg["To"] = "analyst@example.com"
    msg["Subject"] = "URGENT action required: verify password immediately"
    msg.set_content(
        "Your account will be suspended within 24 hours. "
        "Verify your password and OTP passcode at http://198.51.100.7/login "
        "or review https://portal.micros0ft-alerts.example/signin right now."
    )
    msg.add_attachment(
        b"MZ\x90\x00\x03\x00\x00\x00stix-payload-test",
        maintype="application",
        subtype="octet-stream",
        filename="security_patch.pdf.exe",
    )

    scan_resp = client.post(
        "/api/v1/analysis/eml",
        headers=owner_headers,
        files={"file": ("phish_bundle.eml", msg.as_bytes(), "message/rfc822")},
    )
    assert scan_resp.status_code == 201, scan_resp.text
    analysis_uuid = scan_resp.json()["analysis_uuid"]

    ioc_resp = client.get(f"/api/v1/threat-intel/{analysis_uuid}/iocs")
    assert ioc_resp.status_code == 200, ioc_resp.text
    feed = ioc_resp.json()
    assert feed["schema_version"] == "sentinelmail-ioc-feed-v1"
    assert feed["analysis_uuid"] == analysis_uuid
    assert feed["total_iocs"] >= 4
    assert any(item["value"] == "198.51.100.7" for item in feed["ipv4_addresses"])
    assert any(item["defanged_value"].startswith("hxxp://") for item in feed["urls"])
    assert len(feed["file_hashes"]) == 1
    technique_ids = {tech["technique_id"] for tech in feed["mitre_techniques"]}
    assert "T1566.001" in technique_ids
    assert "T1566.002" in technique_ids
    assert "T1598" in technique_ids

    stix_resp_1 = client.get(f"/api/v1/threat-intel/{analysis_uuid}/stix")
    stix_resp_2 = client.get(f"/api/v1/threat-intel/{analysis_uuid}/stix")
    assert stix_resp_1.status_code == 200
    assert "attachment" in stix_resp_1.headers["content-disposition"]
    bundle_1 = stix_resp_1.json()
    bundle_2 = stix_resp_2.json()
    assert bundle_1["type"] == "bundle"
    assert bundle_1["id"] == bundle_2["id"]
    obj_types = {obj["type"] for obj in bundle_1["objects"]}
    assert {"identity", "indicator", "attack-pattern"}.issubset(obj_types)
    patterns = [obj["pattern"] for obj in bundle_1["objects"] if obj["type"] == "indicator"]
    assert any("[ipv4-addr:value = '198.51.100.7']" == p for p in patterns)
    assert any("SHA-256" in p for p in patterns)

    pb_resp = client.get(f"/api/v1/threat-intel/{analysis_uuid}/playbook")
    assert pb_resp.status_code == 200
    pb_data = pb_resp.json()
    assert pb_data["requires_escalation"] is True
    assert pb_data["severity_band"] == "critical"
    assert len(pb_data["steps"]) >= 3

    yara_resp = client.get(f"/api/v1/threat-intel/{analysis_uuid}/yara")
    assert yara_resp.status_code == 200
    assert ".yar" in yara_resp.headers["content-disposition"]
    assert yara_resp.text.startswith("rule SentinelMail_EmailThreat_")
    assert "security_patch.pdf.exe" in yara_resp.text

    sigma_resp = client.get(f"/api/v1/threat-intel/{analysis_uuid}/sigma")
    assert sigma_resp.status_code == 200
    assert ".sigma.yml" in sigma_resp.headers["content-disposition"]
    assert "category: email_gateway" in sigma_resp.text

    sarif_resp = client.get(f"/api/v1/threat-intel/{analysis_uuid}/sarif")
    assert sarif_resp.status_code == 200
    assert ".sarif.json" in sarif_resp.headers["content-disposition"]
    assert sarif_resp.json()["version"] == "2.1.0"

    chatops_resp = client.get(f"/api/v1/threat-intel/{analysis_uuid}/chatops")
    assert chatops_resp.status_code == 200
    assert len(chatops_resp.json()["blocks"]) == 3

    # Logout and register a second user; verify strict ownership boundary
    client.post("/api/v1/auth/logout", headers=owner_headers)
    create_and_login_user(client, username="other_analyst", email="other_analyst@example.com")
    assert client.get(f"/api/v1/threat-intel/{analysis_uuid}/iocs").status_code == 403
    assert client.get(f"/api/v1/threat-intel/{analysis_uuid}/stix").status_code == 403
    assert client.get(f"/api/v1/threat-intel/{analysis_uuid}/playbook").status_code == 403
    assert client.get(f"/api/v1/threat-intel/{analysis_uuid}/yara").status_code == 403
    assert client.get(f"/api/v1/threat-intel/{analysis_uuid}/sigma").status_code == 403
    assert client.get(f"/api/v1/threat-intel/{analysis_uuid}/sarif").status_code == 403
    assert client.get(f"/api/v1/threat-intel/{analysis_uuid}/chatops").status_code == 403
    assert client.get("/api/v1/threat-intel/nonexistent-uuid/iocs").status_code == 404
