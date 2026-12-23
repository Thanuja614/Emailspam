"""API tests for Kubernetes liveness/readiness probes and Prometheus operational metrics."""

from __future__ import annotations

import pytest

from tests.conftest import create_and_login_user


pytestmark = pytest.mark.api


def test_liveness_and_readiness_probes_healthy(client) -> None:
    """Verify /health/live and /health/ready return 200 with expected telemetry when healthy."""
    live = client.get("/api/v1/health/live")
    assert live.status_code == 200
    live_data = live.json()
    assert live_data["status"] == "alive"
    assert live_data["uptime_seconds"] >= 0.0

    ready = client.get("/api/v1/health/ready")
    assert ready.status_code == 200
    ready_data = ready.json()
    assert ready_data["status"] == "ready"
    assert ready_data["database_connected"] is True
    assert ready_data["ml_model_loaded"] is True


def test_readiness_probe_returns_503_when_database_unavailable(client, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify /health/ready returns HTTP 503 when ping_database fails."""
    monkeypatch.setattr("app.api.health.ping_database", lambda _db: False)

    ready = client.get("/api/v1/health/ready")
    assert ready.status_code == 503
    data = ready.json()
    assert data["status"] == "not_ready"
    assert data["database_connected"] is False


def test_prometheus_metrics_reflects_persisted_analyses(client) -> None:
    """Verify /health/metrics outputs Prometheus 0.0.4 format and increments after an analysis."""
    headers = create_and_login_user(client)
    analysis_resp = client.post(
        "/api/v1/analysis/text",
        headers=headers,
        json={
            "raw_email": (
                "From: alerts@verify-account.example\n"
                "Subject: URGENT verify password now\n\n"
                "Click http://198.51.100.1/login immediately to verify your bank credentials."
            )
        },
    )
    assert analysis_resp.status_code == 201

    metrics_resp = client.get("/api/v1/health/metrics")
    assert metrics_resp.status_code == 200
    assert "text/plain" in metrics_resp.headers["content-type"]
    body = metrics_resp.text
    assert "# TYPE espd_analyses_total counter" in body
    assert "espd_db_up 1" in body
    assert "espd_ml_model_loaded 1" in body
    assert "espd_users_total 1" in body
    assert "espd_analyses_total 1" in body
