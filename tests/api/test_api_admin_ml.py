"""API tests for ML model comparison and RBAC-protected Admin governance endpoints."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.conftest import create_and_login_user, promote_and_login_admin


pytestmark = pytest.mark.api


def test_admin_rbac_user_governance_and_model_switching(client: TestClient, db_session) -> None:
    # Standard user cannot access admin endpoints
    user_headers = create_and_login_user(client, username="std_user", email="std@example.com")
    assert client.get("/api/v1/admin/overview").status_code == 403
    assert client.get("/api/v1/admin/monitoring").status_code == 403
    assert client.get("/api/v1/ml/models").status_code == 200

    # Create contact inquiry for triage test
    inq_resp = client.post(
        "/api/v1/contact",
        json={
            "name": "Jane Doe",
            "email": "jane@example.com",
            "subject": "Enterprise API inquiry",
            "category": "enterprise",
            "message": "Looking for PostgreSQL deployment guidance for our mail gateway.",
        },
    )
    inquiry_id = inq_resp.json()["id"]
    std_user_id = client.get("/api/v1/auth/me").json()["id"]

    # Log in as admin
    client.cookies.clear()
    admin_headers = promote_and_login_admin(client, db_session)

    overview = client.get("/api/v1/admin/overview")
    assert overview.status_code == 200
    assert overview.json()["monitoring"]["database_healthy"] is True

    # Toggle standard user active status -> suspended -> active
    suspend = client.patch(
        f"/api/v1/admin/users/{std_user_id}",
        headers=admin_headers,
        json={"is_active": False, "role": "user"},
    )
    assert suspend.status_code == 200
    assert suspend.json()["is_active"] is False

    # Switch active ML model dynamically
    switch = client.post(
        "/api/v1/admin/models/activate",
        headers=admin_headers,
        json={"algorithm_name": "naive_bayes"},
    )
    assert switch.status_code == 200
    assert switch.json()["active_algorithm"] == "naive_bayes"

    # Triage contact inquiry
    triage = client.patch(
        f"/api/v1/admin/contacts/{inquiry_id}",
        headers=admin_headers,
        json={"status": "resolved"},
    )
    assert triage.status_code == 200
    assert triage.json()["status"] == "resolved"

    # Health check reflects active model
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["active_ml_model"] == "naive_bayes"
    assert health.json()["ml_model_loaded"] is True
