"""Tests for health endpoint and database-backed dashboard summary."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_health_endpoint(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "healthy"
    assert body["backend"] == "online"
    assert body["database"] == "connected"
    assert body["storage"]["hash_algorithm"] == "SHA-256"
    assert body["storage"]["encryption_at_rest"] is False
    # Verify security headers are set
    assert response.headers.get("x-content-type-options") == "nosniff"
    assert response.headers.get("x-frame-options") == "DENY"


def test_dashboard_empty_database(client: TestClient) -> None:
    response = client.get("/api/dashboard/summary")
    assert response.status_code == 200
    body = response.json()
    assert body["total_cases"] == 0
    assert body["active_cases"] == 0
    assert body["total_evidence"] == 0
    assert body["integrity_breakdown"] == {
        "verified": 0,
        "mismatch": 0,
        "missing": 0,
        "unverified": 0,
    }
    assert body["recent_cases"] == []
    assert body["recent_activities"] == []
    assert body["system_status"]["database_status"] == "connected"
