"""Comprehensive backend tests for Phase 2 Module 5: Incident Timeline Reconstruction."""

from __future__ import annotations

import io
import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.utils.hashing import compute_sha256_file
from app.utils.storage import resolve_evidence_path

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASET_DIR = REPO_ROOT / "test-datasets" / "phase1"


def _create_case(client: TestClient, title: str = "Timeline Reconstruction Case") -> str:
    resp = client.post(
        "/api/cases",
        json={
            "title": title,
            "description": "Testing chronological UTC timeline reconstruction.",
            "investigation_scope": "Authentication and workstation event logs.",
            "source_information": "Phase 2 Module 5 pytest suite",
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


def _upload_bytes(
    client: TestClient,
    case_id: str,
    filename: str,
    raw: bytes,
    mime: str,
) -> dict:
    resp = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": (filename, io.BytesIO(raw), mime)},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _upload_dataset(client: TestClient, case_id: str, rel_path: str, mime: str) -> dict:
    src = DATASET_DIR / rel_path
    return _upload_bytes(client, case_id, src.name, src.read_bytes(), mime)


def _process(client: TestClient, evidence_id: str) -> dict:
    resp = client.post(f"/api/evidence/{evidence_id}/process")
    assert resp.status_code == 200, resp.text
    return resp.json()["run"]


def test_timeline_utc_ordering_timezone_offsets_and_date_range_validation(
    client: TestClient,
) -> None:
    case_id = _create_case(client, "Mixed Timezone Timeline")
    payload = {
        "schema_version": "1.0",
        "case_id": case_id[:8],
        "records": [
            {
                "event_id": "TZ-2",
                "timestamp": "2026-12-20T20:00:00+02:00",  # 18:00:00Z (middle)
                "host": "WS-104",
                "account": "alice",
                "source_ip": "203.0.113.10",
                "action": "interactive_login",
                "outcome": "failed",
                "event_type": "login",
                "resource": "workstation",
                "details": "Offset +02:00 login failure.",
                "record_origin": "original",
                "source_reference": "tz_idx=0",
            },
            {
                "event_id": "TZ-3",
                "timestamp": "2026-12-20T18:10:00Z",  # 18:10:00Z (latest)
                "host": "WS-104",
                "account": "alice",
                "source_ip": "203.0.113.10",
                "action": "interactive_login",
                "outcome": "success",
                "event_type": "login",
                "resource": "workstation",
                "details": "UTC login success.",
                "record_origin": "original",
                "source_reference": "tz_idx=1",
            },
            {
                "event_id": "TZ-1",
                "timestamp": "2026-12-20T13:30:00-04:00",  # 17:30:00Z (earliest)
                "host": "SRV-01",
                "account": "bob",
                "source_ip": "198.51.100.5",
                "action": "remote_login",
                "outcome": "failed",
                "event_type": "login",
                "resource": "ssh",
                "details": "Offset -04:00 login failure.",
                "record_origin": "original",
                "source_reference": "tz_idx=2",
            },
        ],
    }
    ev = _upload_bytes(
        client,
        case_id,
        "mixed_tz.json",
        json.dumps(payload).encode("utf-8"),
        "application/json",
    )
    _process(client, ev["id"])

    # Oldest-first default
    asc_resp = client.get(f"/api/cases/{case_id}/timeline")
    assert asc_resp.status_code == 200, asc_resp.text
    asc_data = asc_resp.json()
    assert [e["event_id"] for e in asc_data["items"]] == ["TZ-1", "TZ-2", "TZ-3"]
    assert asc_data["items"][0]["raw_timestamp"] == "2026-12-20T13:30:00-04:00"
    assert asc_data["items"][0]["timestamp_utc"] == "2026-12-20T17:30:00Z"
    assert asc_data["items"][0]["has_timezone_difference"] is True
    assert asc_data["items"][2]["has_timezone_difference"] is False

    # Newest-first
    desc_data = client.get(f"/api/cases/{case_id}/timeline", params={"sort_order": "desc"}).json()
    assert [e["event_id"] for e in desc_data["items"]] == ["TZ-3", "TZ-2", "TZ-1"]

    # Range filter supplied in non-UTC offset (+05:30) matching exactly TZ-2 (18:00:00Z == 23:30:00+05:30)
    range_data = client.get(
        f"/api/cases/{case_id}/timeline",
        params={
            "start_time": "2026-12-20T23:30:00+05:30",
            "end_time": "2026-12-20T18:00:00Z",
        },
    ).json()
    assert [e["event_id"] for e in range_data["items"]] == ["TZ-2"]

    # Validation failures: missing timezone, invalid format, start > end
    bad_naive = client.get(f"/api/cases/{case_id}/timeline", params={"start_time": "2026-12-20T18:00:00"})
    assert bad_naive.status_code == 400
    assert bad_naive.json()["error_code"] == "missing_timezone"

    bad_fmt = client.get(f"/api/cases/{case_id}/timeline", params={"end_time": "not-a-timestamp"})
    assert bad_fmt.status_code == 400
    assert bad_fmt.json()["error_code"] == "invalid_timestamp"

    bad_range = client.get(
        f"/api/cases/{case_id}/timeline",
        params={
            "start_time": "2026-12-21T00:00:00Z",
            "end_time": "2026-12-20T00:00:00Z",
        },
    )
    assert bad_range.status_code == 400
    assert bad_range.json()["error_code"] == "invalid_time_range"

    # Missing case returns 404
    assert client.get("/api/cases/00000000-0000-0000-0000-000000000000/timeline").status_code == 404


def test_deterministic_cross_file_ordering_and_all_filters(client: TestClient) -> None:
    case_id = _create_case(client, "Cross-File Deterministic Case")
    csv_ev = _upload_dataset(client, case_id, "main/auth_events_v1.csv", "text/csv")
    json_ev = _upload_dataset(client, case_id, "main/auth_events_v1.json", "application/json")
    non_auth_ev = _upload_dataset(client, case_id, "non-auth/non_auth_original_records.csv", "text/csv")

    _process(client, csv_ev["id"])
    _process(client, json_ev["id"])
    _process(client, non_auth_ev["id"])

    # Default event_category=auth includes both CSV (24) and JSON (24) without silently dropping either
    first = client.get(f"/api/cases/{case_id}/timeline", params={"page_size": 100}).json()
    second = client.get(f"/api/cases/{case_id}/timeline", params={"page_size": 100}).json()
    assert first["total"] == 48
    assert first["summary"]["auth_count"] == 48
    assert first["summary"]["success_count"] == 30
    assert first["summary"]["failed_count"] == 18
    assert first["summary"]["case_non_auth_events_count"] > 0

    order_1 = [(e["timestamp_utc"], e["event_id"], e["original_filename"], e["id"]) for e in first["items"]]
    order_2 = [(e["timestamp_utc"], e["event_id"], e["original_filename"], e["id"]) for e in second["items"]]
    assert order_1 == order_2
    # Tied timestamp+event_id sorts CSV before JSON deterministically
    assert first["items"][0]["original_filename"] == "auth_events_v1.csv"
    assert first["items"][1]["original_filename"] == "auth_events_v1.json"

    # Non-auth filter accurately counts denied/blocked outcomes
    non_auth_resp = client.get(
        f"/api/cases/{case_id}/timeline",
        params={"event_category": "non_auth", "page_size": 100},
    ).json()
    assert non_auth_resp["total"] == first["summary"]["case_non_auth_events_count"]
    assert non_auth_resp["summary"]["denied_count"] + non_auth_resp["summary"]["blocked_count"] > 0

    # All categories combined
    all_resp = client.get(
        f"/api/cases/{case_id}/timeline",
        params={"event_category": "all", "page_size": 200},
    ).json()
    assert all_resp["total"] == 48 + first["summary"]["case_non_auth_events_count"]

    # Individual filters & search & facets
    sample_item = first["items"][0]
    acct_resp = client.get(
        f"/api/cases/{case_id}/timeline",
        params={"account": sample_item["account"], "page_size": 100},
    ).json()
    assert acct_resp["total"] > 0
    assert all(e["account"].lower() == sample_item["account"].lower() for e in acct_resp["items"])

    if sample_item["source_ip"]:
        ip_resp = client.get(
            f"/api/cases/{case_id}/timeline",
            params={"source_ip": sample_item["source_ip"], "page_size": 100},
        ).json()
        assert ip_resp["total"] > 0
        assert all(e["source_ip"] == sample_item["source_ip"] for e in ip_resp["items"])

    type_resp = client.get(
        f"/api/cases/{case_id}/timeline",
        params={"event_type": "logout", "page_size": 100},
    ).json()
    assert type_resp["total"] > 0
    assert all(e["event_type"] == "logout" for e in type_resp["items"])

    outcome_resp = client.get(
        f"/api/cases/{case_id}/timeline",
        params={"outcome": "failed", "page_size": 100},
    ).json()
    assert outcome_resp["total"] == 18

    ev_resp = client.get(
        f"/api/cases/{case_id}/timeline",
        params={"evidence_id": csv_ev["id"], "page_size": 100},
    ).json()
    assert ev_resp["total"] == 24
    assert all(e["evidence_id"] == csv_ev["id"] for e in ev_resp["items"])

    search_resp = client.get(
        f"/api/cases/{case_id}/timeline",
        params={"search": sample_item["event_id"], "page_size": 50},
    ).json()
    assert search_resp["total"] == 2  # CSV + JSON

    # Pagination
    p1 = client.get(f"/api/cases/{case_id}/timeline", params={"page": 1, "page_size": 10}).json()
    p2 = client.get(f"/api/cases/{case_id}/timeline", params={"page": 2, "page_size": 10}).json()
    assert len(p1["items"]) == 10
    assert len(p2["items"]) == 10
    assert p1["total_pages"] == 5
    assert {e["id"] for e in p1["items"]}.isdisjoint({e["id"] for e in p2["items"]})

    # Facets retain all case accounts/evidence even when filtered narrowly
    assert len(search_resp["facets"]["evidence_sources"]) == 3
    assert len(search_resp["facets"]["accounts"]) >= 1


def test_duplicates_conflicts_rejected_and_empty_unprocessed_states(client: TestClient) -> None:
    empty_case_id = _create_case(client, "Empty Case")
    empty_tl = client.get(f"/api/cases/{empty_case_id}/timeline").json()
    assert empty_tl["total"] == 0
    assert empty_tl["items"] == []
    assert empty_tl["summary"]["earliest_timestamp_utc"] is None
    assert empty_tl["summary"]["latest_timestamp_utc"] is None
    assert empty_tl["summary"]["case_unprocessed_evidence_count"] == 0

    # Upload unprocessed file -> must surface in unprocessed_evidence_filenames
    unproc_ev = _upload_dataset(client, empty_case_id, "main/auth_events_v1.csv", "text/csv")
    unproc_tl = client.get(f"/api/cases/{empty_case_id}/timeline").json()
    assert unproc_tl["total"] == 0
    assert unproc_tl["summary"]["case_unprocessed_evidence_count"] == 1
    assert unproc_tl["summary"]["unprocessed_evidence_filenames"] == [unproc_ev["original_filename"]]

    # Duplicates & conflicts preserved
    case_id = _create_case(client, "Duplicates Conflicts & Malformed")
    dup_ev = _upload_dataset(client, case_id, "duplicates/test_duplicates.csv", "text/csv")
    mal_ev = _upload_dataset(client, case_id, "malformed/test_malformed.csv", "text/csv")
    _process(client, dup_ev["id"])
    mal_run = _process(client, mal_ev["id"])

    tl = client.get(f"/api/cases/{case_id}/timeline", params={"event_category": "all", "page_size": 100}).json()
    assert tl["summary"]["exact_duplicate_count"] >= 1
    assert tl["summary"]["equivalent_duplicate_count"] >= 1
    assert tl["summary"]["conflict_count"] >= 1
    assert tl["summary"]["case_rejected_records_count"] == mal_run["rejected_count"]
    assert mal_run["rejected_count"] > 0

    conflict_only = client.get(
        f"/api/cases/{case_id}/timeline",
        params={"event_category": "all", "duplicate_status": "conflict"},
    ).json()
    assert conflict_only["total"] == tl["summary"]["conflict_count"]
    assert all(e["conflict_details"] for e in conflict_only["items"])

    # Case isolation: empty_case_id must never see records from case_id
    other_tl = client.get(f"/api/cases/{empty_case_id}/timeline", params={"event_category": "all"}).json()
    assert other_tl["total"] == 0
    assert other_tl["summary"]["case_rejected_records_count"] == 0


def test_live_integrity_status_superseded_runs_archived_case_and_immutability(
    client: TestClient,
    test_settings: Settings,
) -> None:
    case_id = _create_case(client, "Integrity & Lifecycle Timeline")
    ev = _upload_dataset(client, case_id, "main/auth_events_v1.csv", "text/csv")
    original_sha = ev["sha256_hash"]

    # Process once, then re-process to generate a superseded run
    run1 = _process(client, ev["id"])
    run2 = _process(client, ev["id"])
    assert run1["id"] != run2["id"]

    default_tl = client.get(f"/api/cases/{case_id}/timeline", params={"page_size": 100}).json()
    assert default_tl["total"] == 24
    assert default_tl["summary"]["case_superseded_runs_count"] == 1
    assert all(e["run_is_superseded"] is False for e in default_tl["items"])

    with_superseded = client.get(
        f"/api/cases/{case_id}/timeline",
        params={"include_superseded": "true", "page_size": 100},
    ).json()
    assert with_superseded["total"] == 48
    assert sum(1 for e in with_superseded["items"] if e["run_is_superseded"]) == 24

    # Locate vault file and verify original bytes before reading timeline
    ev_dir = test_settings.evidence_storage_dir / case_id / ev["id"]
    stored_files = list(ev_dir.iterdir())
    assert len(stored_files) == 1
    stored_path = resolve_evidence_path(
        test_settings.evidence_storage_dir, case_id, ev["id"], stored_files[0].name
    )
    assert compute_sha256_file(stored_path) == original_sha
    assert default_tl["items"][0]["evidence_integrity_status"] == "verified"
    assert default_tl["items"][0]["hash_matches_current_baseline"] is True
    assert default_tl["items"][0]["current_recorded_sha256"] == original_sha

    # Archive case: timeline remains readable
    arch = client.patch(f"/api/cases/{case_id}/archive")
    assert arch.status_code == 200
    archived_tl = client.get(f"/api/cases/{case_id}/timeline", params={"page_size": 100}).json()
    assert archived_tl["case"]["status"] == "archived"
    assert archived_tl["total"] == 24

    # Simulate tampering on disk + explicit integrity verify -> timeline reflects live 'mismatch'
    original_bytes = stored_path.read_bytes()
    stored_path.write_bytes(original_bytes + b"\n# tampered")
    ver = client.post(f"/api/evidence/{ev['id']}/verify").json()
    assert ver["integrity_status"] == "mismatch"

    tampered_tl = client.get(f"/api/cases/{case_id}/timeline", params={"page_size": 100}).json()
    assert tampered_tl["summary"]["case_flagged_evidence_count"] == 1
    assert tampered_tl["summary"]["flagged_evidence_filenames"] == [ev["original_filename"]]
    assert tampered_tl["items"][0]["evidence_integrity_status"] == "mismatch"
    # Baseline DB hash still equals processing snapshot (never confused with live disk check)
    assert tampered_tl["items"][0]["hash_matches_current_baseline"] is True
    assert tampered_tl["items"][0]["evidence_sha256"] == original_sha
