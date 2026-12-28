"""Tests for investigation case lifecycle, pagination, sorting, and summaries."""

from __future__ import annotations

import io
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings


def _create_case(client: TestClient, title: str, suffix: str = "1") -> str:
    resp = client.post(
        "/api/cases",
        json={
            "title": title,
            "description": f"Investigation description for test case {suffix}.",
            "investigation_scope": f"Host scope and timeframe window {suffix}.",
            "source_information": f"Ticket INC-200{suffix}",
        },
    )
    assert resp.status_code == 201
    return resp.json()["id"]


def test_create_list_get_update_archive_case(client: TestClient, sample_case_payload: dict[str, str]) -> None:
    # Create
    create_resp = client.post("/api/cases", json=sample_case_payload)
    assert create_resp.status_code == 201
    created = create_resp.json()
    case_id = created["id"]
    assert created["title"] == sample_case_payload["title"]
    assert created["status"] == "active"
    assert created["evidence_count"] == 0
    assert created["evidence_summary"] == {
        "total": 0,
        "csv": 0,
        "json": 0,
        "verified": 0,
        "mismatch": 0,
        "missing": 0,
        "unverified": 0,
    }
    assert created["latest_activity"]["action"] == "case.created"

    # List & search
    list_resp = client.get("/api/cases", params={"search": "SSH", "status": "active"})
    assert list_resp.status_code == 200
    body = list_resp.json()
    assert body["total"] == 1
    assert body["page"] == 1
    assert body["total_pages"] == 1
    assert body["items"][0]["id"] == case_id

    # Filter mismatch
    empty_resp = client.get("/api/cases", params={"status": "closed"})
    assert empty_resp.status_code == 200
    assert empty_resp.json()["total"] == 0
    assert empty_resp.json()["total_pages"] == 0

    # Get details
    get_resp = client.get(f"/api/cases/{case_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == case_id
    assert get_resp.json()["latest_activity"]["action"] == "case.created"

    # Update info and close
    update_resp = client.put(
        f"/api/cases/{case_id}",
        json={"title": "Updated SSH Review", "status": "closed"},
    )
    assert update_resp.status_code == 200
    updated = update_resp.json()
    assert updated["title"] == "Updated SSH Review"
    assert updated["status"] == "closed"
    assert updated["latest_activity"]["action"] == "case.status_changed"

    # Archive
    archive_resp = client.patch(f"/api/cases/{case_id}/archive")
    assert archive_resp.status_code == 200
    archived = archive_resp.json()
    assert archived["status"] == "archived"
    assert archived["latest_activity"]["action"] == "case.archived"

    # Re-archiving conflicts cleanly
    conflict_resp = client.patch(f"/api/cases/{case_id}/archive")
    assert conflict_resp.status_code == 409

    # Dashboard reflects archived case count accurately
    dash_resp = client.get("/api/dashboard/summary")
    assert dash_resp.json()["total_cases"] == 1
    assert dash_resp.json()["active_cases"] == 0
    assert dash_resp.json()["archived_cases"] == 1


def test_case_pagination_and_sorting(client: TestClient) -> None:
    id_alpha = _create_case(client, "Alpha Incident", "1")
    id_beta = _create_case(client, "Beta Incident", "2")
    id_gamma = _create_case(client, "Gamma Incident", "3")

    # Give Beta 2 evidence files, Gamma 1 evidence file, Alpha 0
    client.post(
        f"/api/cases/{id_beta}/evidence",
        files={"file": ("b1.csv", io.BytesIO(b"a,b\n1,2\n"), "text/csv")},
    )
    client.post(
        f"/api/cases/{id_beta}/evidence",
        files={"file": ("b2.json", io.BytesIO(b'[{"a":1}]'), "application/json")},
    )
    client.post(
        f"/api/cases/{id_gamma}/evidence",
        files={"file": ("g1.csv", io.BytesIO(b"a,b\n3,4\n"), "text/csv")},
    )

    # Close Alpha so we can verify status sorting too
    client.put(f"/api/cases/{id_alpha}", json={"status": "closed"})

    # Pagination page 1 of size 2
    p1 = client.get("/api/cases", params={"page": 1, "page_size": 2, "sort_by": "title", "sort_order": "asc"})
    assert p1.status_code == 200
    b1 = p1.json()
    assert b1["total"] == 3
    assert b1["page"] == 1
    assert b1["page_size"] == 2
    assert b1["total_pages"] == 2
    assert [c["title"] for c in b1["items"]] == ["Alpha Incident", "Beta Incident"]

    # Page 2
    p2 = client.get("/api/cases", params={"page": 2, "page_size": 2, "sort_by": "title", "sort_order": "asc"})
    assert p2.status_code == 200
    b2 = p2.json()
    assert [c["title"] for c in b2["items"]] == ["Gamma Incident"]

    # Out-of-range page returns empty items while preserving total
    p9 = client.get("/api/cases", params={"page": 9, "page_size": 2})
    assert p9.status_code == 200
    assert p9.json()["items"] == []
    assert p9.json()["total"] == 3
    assert p9.json()["total_pages"] == 2

    # Legacy limit/offset backward compatibility
    legacy = client.get("/api/cases", params={"limit": 1, "offset": 1, "sort_by": "title", "sort_order": "asc"})
    assert legacy.status_code == 200
    assert [c["title"] for c in legacy.json()["items"]] == ["Beta Incident"]

    # Sort by evidence_count desc
    by_ev_desc = client.get("/api/cases", params={"sort_by": "evidence_count", "sort_order": "desc"})
    assert by_ev_desc.status_code == 200
    assert [c["id"] for c in by_ev_desc.json()["items"]] == [id_beta, id_gamma, id_alpha]

    # Sort by evidence_count asc
    by_ev_asc = client.get("/api/cases", params={"sort_by": "evidence_count", "sort_order": "asc"})
    assert by_ev_asc.status_code == 200
    assert [c["id"] for c in by_ev_asc.json()["items"]] == [id_alpha, id_gamma, id_beta]

    # Sort by status asc (active < closed)
    by_status = client.get("/api/cases", params={"sort_by": "status", "sort_order": "asc"})
    assert by_status.status_code == 200
    assert by_status.json()["items"][-1]["id"] == id_alpha

    # Sort by created_at asc
    by_created = client.get("/api/cases", params={"sort_by": "created_at", "sort_order": "asc"})
    assert by_created.status_code == 200
    assert [c["id"] for c in by_created.json()["items"]] == [id_alpha, id_beta, id_gamma]


def test_case_evidence_summary_and_archive_preservation(
    client: TestClient,
    sample_case_payload: dict[str, str],
    test_settings: Settings,
) -> None:
    case_id = client.post("/api/cases", json=sample_case_payload).json()["id"]

    # Upload 1 CSV and 1 JSON
    csv_ev = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("auth.csv", io.BytesIO(b"ts,user\n2026-12-20T00:00:00Z,emp1\n"), "text/csv")},
    ).json()
    json_ev = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("auth.json", io.BytesIO(b'[{"ts":"2026-12-20T00:00:00Z"}]'), "application/json")},
    ).json()

    # Tamper the JSON file on disk and re-verify so mismatch is reflected in summary
    json_dir = test_settings.evidence_storage_dir / case_id / json_ev["id"]
    stored_json: Path = next(json_dir.iterdir())
    stored_json.write_bytes(b'[{"ts":"2026-12-20T00:00:01Z"}]')
    verify_resp = client.post(f"/api/evidence/{json_ev['id']}/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["integrity_status"] == "mismatch"

    # Case details & list reflect CSV=1, JSON=1, verified=1, mismatch=1
    detail = client.get(f"/api/cases/{case_id}").json()
    assert detail["evidence_count"] == 2
    assert detail["evidence_summary"] == {
        "total": 2,
        "csv": 1,
        "json": 1,
        "verified": 1,
        "mismatch": 1,
        "missing": 0,
        "unverified": 0,
    }
    assert detail["latest_activity"]["action"] == "evidence.verified_failed"

    # Archive case — evidence & summary stay preserved, new uploads rejected
    arch_resp = client.patch(f"/api/cases/{case_id}/archive")
    assert arch_resp.status_code == 200
    archived = arch_resp.json()
    assert archived["status"] == "archived"
    assert archived["evidence_summary"]["total"] == 2
    assert archived["evidence_summary"]["csv"] == 1
    assert archived["evidence_summary"]["json"] == 1
    assert archived["evidence_summary"]["mismatch"] == 1

    blocked_upload = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("extra.csv", io.BytesIO(b"a,b\n1,2\n"), "text/csv")},
    )
    assert blocked_upload.status_code == 409

    # Original CSV evidence still verifies after archiving
    assert client.post(f"/api/evidence/{csv_ev['id']}/verify").json()["matches"] is True


def test_case_validation_and_invalid_query_params(client: TestClient) -> None:
    bad_resp = client.post("/api/cases", json={"title": "Hi", "description": "short"})
    assert bad_resp.status_code == 422
    assert bad_resp.json()["error_code"] == "request_validation_error"

    missing_resp = client.get("/api/cases/00000000-0000-0000-0000-000000000000")
    assert missing_resp.status_code == 404

    # Invalid pagination / sort / status parameters
    assert client.get("/api/cases", params={"page": 0}).status_code == 422
    assert client.get("/api/cases", params={"page_size": 0}).status_code == 422
    assert client.get("/api/cases", params={"page_size": 500}).status_code == 422
    assert client.get("/api/cases", params={"offset": -1}).status_code == 422
    assert client.get("/api/cases", params={"limit": 0}).status_code == 422
    assert client.get("/api/cases", params={"sort_by": "invalid_col"}).status_code == 422
    assert client.get("/api/cases", params={"sort_order": "sideways"}).status_code == 422
    assert client.get("/api/cases", params={"status": "unknown_status"}).status_code == 422
