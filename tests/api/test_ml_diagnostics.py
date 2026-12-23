"""API tests for GET /api/v1/ml/diagnostics and POST /api/v1/ml/threshold-sweep."""

from __future__ import annotations

import pytest

from tests.conftest import create_and_login_user


pytestmark = pytest.mark.api


def test_ml_diagnostics_drift_and_threshold_sweep_endpoints(client) -> None:
    """Verify insufficient_samples initially, real PSI report after 6 scans, and calibration math."""
    assert client.get("/api/v1/ml/diagnostics").status_code == 401

    headers = create_and_login_user(client, username="ml_diag_user", email="mldiag@example.com")
    initial = client.get("/api/v1/ml/diagnostics")
    assert initial.status_code == 200
    assert initial.json()["drift_status"] == "insufficient_samples"
    assert initial.json()["drift_report"] is None

    # Submit 6 emails so diagnostics can compute earliest-half vs latest-half PSI shift.
    for idx in range(6):
        is_spam = idx >= 3
        text = (
            f"URGENT win $5000 cash reward click http://promo.example/{idx}"
            if is_spam
            else f"Weekly engineering sprint notes and database migration review {idx}"
        )
        res = client.post("/api/v1/analysis/text", headers=headers, json={"raw_email": text})
        assert res.status_code == 201

    populated = client.get("/api/v1/ml/diagnostics")
    assert populated.status_code == 200
    data = populated.json()
    assert data["persisted_sample_count"] == 6
    assert data["drift_report"] is not None
    assert data["drift_report"]["baseline_count"] == 3
    assert data["drift_report"]["current_count"] == 3

    sweep = client.post(
        "/api/v1/ml/threshold-sweep",
        headers=headers,
        json={
            "y_true": [0, 0, 1, 1],
            "y_prob": [0.1, 0.3, 0.7, 0.9],
            "thresholds": [0.4, 0.5, 0.8],
        },
    )
    assert sweep.status_code == 200
    sweep_json = sweep.json()
    assert sweep_json["best_f1_threshold"] == 0.4
    assert len(sweep_json["points"]) == 3
