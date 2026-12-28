"""Tests ensuring real application actions populate activity logs."""

from __future__ import annotations

import io

from fastapi.testclient import TestClient


def test_activity_logs_capture_real_actions(
    client: TestClient,
    sample_case_payload: dict[str, str],
) -> None:
    case_id = client.post("/api/cases", json=sample_case_payload).json()["id"]
    client.put(f"/api/cases/{case_id}", json={"description": "Updated description for incident review."})
    ev_id = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("events.csv", io.BytesIO(b"ts,msg\n2026-12-01,ok\n"), "text/csv")},
    ).json()["id"]
    client.post(f"/api/evidence/{ev_id}/verify")
    client.patch(f"/api/cases/{case_id}/archive")

    logs_resp = client.get("/api/activity", params={"case_id": case_id})
    assert logs_resp.status_code == 200
    body = logs_resp.json()
    assert body["total"] == 5

    actions = {item["action"] for item in body["items"]}
    assert actions == {
        "case.created",
        "case.updated",
        "evidence.uploaded",
        "evidence.verified_ok",
        "case.archived",
    }

    # Filter by specific action
    filtered = client.get("/api/activity", params={"action": "evidence.uploaded"})
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1
    assert filtered.json()["items"][0]["evidence_id"] == ev_id
