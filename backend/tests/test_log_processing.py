"""Comprehensive backend tests for Phase 1 Person 3: Log Processing & Normalization."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.models.evidence import Evidence, IntegrityStatus
from app.utils.hashing import compute_sha256_file
from app.utils.log_parser import LogParseError, parse_and_normalize_evidence

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASET_DIR = REPO_ROOT / "test-datasets" / "phase1"


def _create_case(client: TestClient, title: str = "Phase 1 Log Review") -> str:
    resp = client.post(
        "/api/cases",
        json={
            "title": title,
            "description": "Testing deterministic CSV and JSON log processing and normalization.",
            "investigation_scope": "Authentication and workstation event logs.",
            "source_information": "Phase 1 synthetic dataset suite",
        },
    )
    assert resp.status_code == 201
    return resp.json()["id"]


def _upload_dataset_file(client: TestClient, case_id: str, rel_path: str, mime: str) -> dict:
    src_path = DATASET_DIR / rel_path
    raw = src_path.read_bytes()
    resp = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": (src_path.name, io.BytesIO(raw), mime)},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_process_main_csv_and_json_deterministic_and_within_evidence_scope(
    client: TestClient,
    test_settings: Settings,
) -> None:
    case_id = _create_case(client)
    csv_ev = _upload_dataset_file(client, case_id, "main/auth_events_v1.csv", "text/csv")
    json_ev = _upload_dataset_file(client, case_id, "main/auth_events_v1.json", "application/json")

    csv_proc = client.post(f"/api/evidence/{csv_ev['id']}/process")
    assert csv_proc.status_code == 200, csv_proc.text
    csv_run = csv_proc.json()["run"]
    assert csv_run["status"] == "completed"
    assert csv_run["duplicate_scope"] == "within_evidence"
    assert csv_run["detected_schema"] == "phase1_v1"
    assert csv_run["external_case_id"] == "fae28314"
    assert csv_run["total_records"] == 24
    assert csv_run["auth_accepted_count"] == 24
    assert csv_run["non_auth_count"] == 0
    assert csv_run["rejected_count"] == 0
    assert csv_run["unique_count"] == 24
    assert csv_run["conflict_count"] == 0

    # Process JSON into the SAME case — within-evidence default must NOT mark cross-file rows as duplicates!
    json_proc = client.post(f"/api/evidence/{json_ev['id']}/process")
    assert json_proc.status_code == 200, json_proc.text
    json_run = json_proc.json()["run"]
    assert json_run["status"] == "completed"
    assert json_run["external_case_id"] == "fae28314"
    assert json_run["external_case_title"] == "Unauthorized Access to Confidential Files"
    assert json_run["total_records"] == 24
    assert json_run["auth_accepted_count"] == 24
    assert json_run["unique_count"] == 24
    assert json_run["exact_duplicate_count"] == 0
    assert json_run["equivalent_duplicate_count"] == 0
    assert json_run["conflict_count"] == 0

    # Compare normalized outputs from CSV vs JSON
    csv_events = client.get(
        f"/api/cases/{case_id}/logs/events",
        params={"evidence_id": csv_ev["id"], "page_size": 50},
    ).json()["items"]
    json_events = client.get(
        f"/api/cases/{case_id}/logs/events",
        params={"evidence_id": json_ev["id"], "page_size": 50},
    ).json()["items"]
    assert len(csv_events) == 24
    assert len(json_events) == 24

    # 15 success (including logouts), 9 failed
    assert sum(1 for e in csv_events if e["outcome"] == "success") == 15
    assert sum(1 for e in csv_events if e["outcome"] == "failed") == 9

    comparable_fields = (
        "event_id",
        "timestamp_utc",
        "host",
        "account",
        "source_ip",
        "action",
        "outcome",
        "event_type",
        "event_category",
        "resource",
        "details",
        "external_case_id",
        "record_origin",
        "source_reference",
        "canonical_fingerprint",
    )
    for c_ev, j_ev in zip(csv_events, json_events):
        for field in comparable_fields:
            assert c_ev[field] == j_ev[field]

    # Verify full evidence traceability
    assert csv_events[0]["case_id"] == case_id
    assert csv_events[0]["evidence_id"] == csv_ev["id"]
    assert csv_events[0]["original_filename"] == "auth_events_v1.csv"
    assert csv_events[0]["evidence_sha256"] == csv_ev["sha256_hash"]
    assert csv_events[0]["source_row_or_index"] == "csv_line=2"
    assert json_events[0]["source_row_or_index"] == "json_index=0"

    # Verify stored vault files remained byte-for-byte unchanged
    csv_vault_file = next((test_settings.evidence_storage_dir / case_id / csv_ev["id"]).iterdir())
    assert compute_sha256_file(csv_vault_file) == csv_ev["sha256_hash"]

    # External case mismatch warning recorded (non-destructive)
    assert any(w["code"] == "external_case_id_mismatch" for w in csv_run["warnings"])


def test_duplicate_classification_csv_and_json_separately(client: TestClient) -> None:
    expected_sequence = [
        "unique",
        "exact_duplicate",
        "equivalent_duplicate",
        "conflict",
        "unique",
    ]

    for rel_path, mime in [
        ("duplicates/test_duplicates.csv", "text/csv"),
        ("duplicates/test_duplicates.json", "application/json"),
    ]:
        case_id = _create_case(client, f"Dup Test {rel_path}")
        ev = _upload_dataset_file(client, case_id, rel_path, mime)
        proc = client.post(f"/api/evidence/{ev['id']}/process")
        assert proc.status_code == 200
        run = proc.json()["run"]
        assert run["status"] == "completed"
        assert run["total_records"] == 5
        assert run["unique_count"] == 2
        assert run["exact_duplicate_count"] == 1
        assert run["equivalent_duplicate_count"] == 1
        assert run["conflict_count"] == 1

        events = client.get(
            f"/api/cases/{case_id}/logs/events",
            params={"evidence_id": ev["id"], "page_size": 50},
        ).json()["items"]
        events_by_index = sorted(events, key=lambda x: x["record_index"])
        assert [e["duplicate_status"] for e in events_by_index] == expected_sequence

        # Conflict is NOT merged; points to baseline AUTH-1001 and explains diff
        baseline_id = events_by_index[0]["id"]
        assert events_by_index[1]["duplicate_of_event_id"] == baseline_id
        assert events_by_index[2]["duplicate_of_event_id"] == baseline_id
        assert events_by_index[3]["duplicate_of_event_id"] == baseline_id
        assert events_by_index[3]["outcome"] == "success"
        assert events_by_index[0]["outcome"] == "failed"
        assert "outcome" in (events_by_index[3]["conflict_details"] or "")

        conflicts_resp = client.get(f"/api/cases/{case_id}/logs/conflicts").json()
        assert conflicts_resp["total"] == 3  # exact_dup + equiv_dup + conflict
        only_conflicts = client.get(
            f"/api/cases/{case_id}/logs/conflicts",
            params={"duplicate_status": "conflict"},
        ).json()
        assert only_conflicts["total"] == 1
        assert only_conflicts["items"][0]["event_id"] == "AUTH-1001"


def test_malformed_csv_and_json_reject_all_bad_rows_with_reasons(client: TestClient) -> None:
    # Malformed CSV: 8 bad rows
    case_csv = _create_case(client, "Malformed CSV")
    ev_csv = _upload_dataset_file(client, case_csv, "malformed/test_malformed.csv", "text/csv")
    proc_csv = client.post(f"/api/evidence/{ev_csv['id']}/process")
    assert proc_csv.status_code == 200
    run_csv = proc_csv.json()["run"]
    assert run_csv["status"] == "completed_with_errors"
    assert run_csv["total_records"] == 8
    assert run_csv["auth_accepted_count"] == 0
    assert run_csv["rejected_count"] == 8

    rej_csv = client.get(f"/api/cases/{case_csv}/logs/rejected").json()["items"]
    assert len(rej_csv) == 8
    rej_by_line = {r["source_row_or_index"]: r for r in rej_csv}
    assert "missing_required_field" in rej_by_line["csv_line=2"]["error_codes"]  # empty outcome
    assert "missing_required_field" in rej_by_line["csv_line=3"]["error_codes"]  # empty account
    assert "invalid_timestamp" in rej_by_line["csv_line=4"]["error_codes"]       # 2026-13-45T99:00:00Z
    assert "missing_timezone" in rej_by_line["csv_line=5"]["error_codes"]        # no timezone
    assert "invalid_ip_address" in rej_by_line["csv_line=6"]["error_codes"]      # 999.1.1.1
    assert "unsupported_outcome" in rej_by_line["csv_line=7"]["error_codes"]     # maybe
    assert "too_few_columns" in rej_by_line["csv_line=8"]["error_codes"]         # 11 cols
    assert "too_many_columns" in rej_by_line["csv_line=9"]["error_codes"]        # 14 cols

    # Malformed JSON: 5 bad entries
    case_json = _create_case(client, "Malformed JSON")
    ev_json = _upload_dataset_file(client, case_json, "malformed/test_malformed.json", "application/json")
    proc_json = client.post(f"/api/evidence/{ev_json['id']}/process")
    assert proc_json.status_code == 200
    run_json = proc_json.json()["run"]
    assert run_json["status"] == "completed_with_errors"
    assert run_json["total_records"] == 5
    assert run_json["auth_accepted_count"] == 0
    assert run_json["rejected_count"] == 5

    rej_json = client.get(f"/api/cases/{case_json}/logs/rejected").json()["items"]
    assert len(rej_json) == 5
    rej_by_idx = {r["source_row_or_index"]: r for r in rej_json}
    assert "missing_required_field" in rej_by_idx["json_index=0"]["error_codes"]  # missing account
    assert "missing_required_field" in rej_by_idx["json_index=1"]["error_codes"]  # null outcome
    assert "invalid_field_type" in rej_by_idx["json_index=2"]["error_codes"]      # numeric timestamp
    assert "invalid_field_type" in rej_by_idx["json_index=3"]["error_codes"]      # numeric IP
    assert "non_object_record" in rej_by_idx["json_index=4"]["error_codes"]       # "not-an-object"


def test_non_auth_records_separated_and_preserved(client: TestClient) -> None:
    case_id = _create_case(client, "Non Auth Separation")
    ev = _upload_dataset_file(client, case_id, "non-auth/non_auth_original_records.csv", "text/csv")

    proc = client.post(f"/api/evidence/{ev['id']}/process")
    assert proc.status_code == 200
    run = proc.json()["run"]
    assert run["status"] == "completed"
    assert run["total_records"] == 7
    assert run["auth_accepted_count"] == 0
    assert run["non_auth_count"] == 7
    assert run["rejected_count"] == 0

    auth_only = client.get(
        f"/api/cases/{case_id}/logs/events",
        params={"event_category": "auth"},
    ).json()
    assert auth_only["total"] == 0

    non_auth = client.get(
        f"/api/cases/{case_id}/logs/events",
        params={"event_category": "non_auth"},
    ).json()
    assert non_auth["total"] == 7
    event_ids = {item["event_id"] for item in non_auth["items"]}
    assert event_ids == {
        "FILE-2001",
        "FILE-2002",
        "FILE-2003",
        "FILE-2004",
        "NET-3001",
        "FILE-2005",
        "SYS-4001",
    }
    outcomes = {item["event_id"]: item["outcome"] for item in non_auth["items"]}
    assert outcomes["FILE-2004"] == "denied"
    assert outcomes["NET-3001"] == "blocked"


def test_legacy_stage0_schema_mapping_and_reprocessing_history(client: TestClient) -> None:
    case_id = _create_case(client, "Legacy + Reprocess Test")
    legacy_csv = (
        "timestamp_utc,host,username,event_id,event_type,source_ip,resource,action,status,details\n"
        "2026-12-20T18:42:11Z,WS-104,EMP-204,AUTH-1001,login,203.0.113.24,workstation,interactive_login,failed,Failed login.\n"
        "2026-12-20T18:51:16Z,WS-104,EMP-204,FILE-2001,file_access,203.0.113.24,Finance/Q4_Budget.xlsx,read,success,File read.\n"
    ).encode("utf-8")

    ev = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("legacy_evidence.csv", io.BytesIO(legacy_csv), "text/csv")},
    ).json()

    # Run 1
    r1 = client.post(f"/api/evidence/{ev['id']}/process").json()["run"]
    assert r1["detected_schema"] == "legacy_v0"
    assert r1["auth_accepted_count"] == 1
    assert r1["non_auth_count"] == 1
    assert r1["unique_count"] == 2
    assert r1["is_superseded"] is False
    assert any(w["code"] == "legacy_field_mapped" for w in r1["warnings"])

    # Run 2 (reprocess same file — must supersede Run 1 and NOT duplicate active rows or self-duplicate)
    r2 = client.post(f"/api/evidence/{ev['id']}/process").json()["run"]
    assert r2["id"] != r1["id"]
    assert r2["is_superseded"] is False
    assert r2["unique_count"] == 2
    assert r2["exact_duplicate_count"] == 0
    assert r2["conflict_count"] == 0

    runs = client.get(f"/api/evidence/{ev['id']}/logs/runs").json()
    assert runs["total"] == 2
    runs_by_id = {item["id"]: item for item in runs["items"]}
    assert runs_by_id[r1["id"]]["is_superseded"] is True
    assert runs_by_id[r1["id"]]["superseded_by_run_id"] == r2["id"]
    assert runs_by_id[r2["id"]]["is_superseded"] is False

    # Active events endpoint returns ONLY Run 2's 2 events (not 4)
    active_events = client.get(f"/api/cases/{case_id}/logs/events").json()
    assert active_events["total"] == 2
    assert all(e["ingestion_run_id"] == r2["id"] for e in active_events["items"])

    # Activity logs record both processing runs
    acts = client.get("/api/activity", params={"case_id": case_id, "action": "logs.processed"}).json()
    assert acts["total"] == 2


def test_integrity_gate_blocks_mismatch_missing_unverified_without_mutating_evidence(
    client: TestClient,
    test_engine,
    test_settings: Settings,
) -> None:
    case_id = _create_case(client, "Integrity Gate Test")
    ev = _upload_dataset_file(client, case_id, "main/auth_events_v1.csv", "text/csv")

    # 1. Tamper stored file and run Stage 0 verify -> integrity_status becomes 'mismatch'
    vault_file = next((test_settings.evidence_storage_dir / case_id / ev["id"]).iterdir())
    vault_file.write_bytes((DATASET_DIR / "tampered/test_tampered_copy.csv").read_bytes())
    verify_resp = client.post(f"/api/evidence/{ev['id']}/verify").json()
    assert verify_resp["integrity_status"] == "mismatch"

    blocked_mismatch = client.post(f"/api/evidence/{ev['id']}/process")
    assert blocked_mismatch.status_code == 409
    assert "mismatch" in blocked_mismatch.json()["message"].lower()

    # Confirm integrity_status stayed untouched and 0 processing runs created
    assert client.get(f"/api/evidence/{ev['id']}").json()["integrity_status"] == "mismatch"
    assert client.get(f"/api/evidence/{ev['id']}/logs/runs").json()["total"] == 0

    # 2. Delete stored file -> verify -> 'missing' -> blocked
    vault_file.unlink()
    assert client.post(f"/api/evidence/{ev['id']}/verify").json()["integrity_status"] == "missing"
    blocked_missing = client.post(f"/api/evidence/{ev['id']}/process")
    assert blocked_missing.status_code == 409
    assert "missing" in blocked_missing.json()["message"].lower()

    # 3. Unverified evidence -> blocked without changing integrity_status
    SessionLocal = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    with SessionLocal() as db:
        row = db.get(Evidence, ev["id"])
        assert row is not None
        row.integrity_status = IntegrityStatus.UNVERIFIED.value
        db.commit()

    blocked_unverified = client.post(f"/api/evidence/{ev['id']}/process")
    assert blocked_unverified.status_code == 409
    assert client.get(f"/api/evidence/{ev['id']}").json()["integrity_status"] == "unverified"

    # 4. Missing evidence ID -> 404
    assert client.post("/api/evidence/00000000-0000-0000-0000-000000000000/process").status_code == 404


def test_truncated_and_empty_dataset_files_and_external_case_prefix(
    client: TestClient,
    test_engine,
    test_settings: Settings,
) -> None:
    # Direct parser checks on truncated JSON & empty CSV fixtures
    try:
        parse_and_normalize_evidence(
            (DATASET_DIR / "truncated/test_truncated.json").read_bytes(),
            file_type="json",
            authoritative_case_id="fae28314-0000-0000-0000-000000000001",
        )
        raise AssertionError("Expected LogParseError for truncated JSON")
    except LogParseError as exc:
        assert exc.error_code == "invalid_json"

    try:
        parse_and_normalize_evidence(
            (DATASET_DIR / "empty/test_empty.csv").read_bytes(),
            file_type="csv",
            authoritative_case_id="fae28314-0000-0000-0000-000000000001",
        )
        raise AssertionError("Expected LogParseError for empty CSV")
    except LogParseError as exc:
        assert exc.error_code == "empty_file"

    # Prefix match warning check
    res = parse_and_normalize_evidence(
        (DATASET_DIR / "main/auth_events_v1.json").read_bytes(),
        file_type="json",
        authoritative_case_id="fae28314-bb98-45bf-a6f8-e86e235799a5",
    )
    assert any(w.code == "external_case_prefix_match" for w in res.warnings)
    assert not any(w.code == "external_case_id_mismatch" for w in res.warnings)

    # Simulate an unparseable JSON object stored on disk and verify failed run persistence
    case_id = _create_case(client, "Unparseable JSON Run")
    bad_json_bytes = json.dumps({"note": "missing records array"}).encode("utf-8")
    ev = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("no_records.json", io.BytesIO(bad_json_bytes), "application/json")},
    ).json()
    proc = client.post(f"/api/evidence/{ev['id']}/process")
    assert proc.status_code == 200
    run = proc.json()["run"]
    assert run["status"] == "failed"
    assert "invalid_json_structure" in (run["error_summary"] or "")

    # Tampered copy uploaded as its own evidence file hashes validly and runs deterministically
    tampered_ev = _upload_dataset_file(client, case_id, "tampered/test_tampered_copy.csv", "text/csv")
    tampered_proc = client.post(f"/api/evidence/{tampered_ev['id']}/process").json()["run"]
    assert tampered_proc["status"] == "completed"
    assert tampered_proc["auth_accepted_count"] == 24
    assert tampered_ev["sha256_hash"] != hashlib.sha256(
        (DATASET_DIR / "main/auth_events_v1.csv").read_bytes()
    ).hexdigest()


def test_archived_case_blocks_processing_without_side_effects_and_keeps_reads_and_verify(
    client: TestClient,
) -> None:
    case_id = _create_case(client, "Archived Case Processing Gate")
    csv_ev = _upload_dataset_file(client, case_id, "main/auth_events_v1.csv", "text/csv")
    unproc_ev = _upload_dataset_file(client, case_id, "non-auth/non_auth_original_records.csv", "text/csv")

    # Process csv_ev while active
    first_proc = client.post(f"/api/evidence/{csv_ev['id']}/process")
    assert first_proc.status_code == 200
    assert first_proc.json()["run"]["auth_accepted_count"] == 24

    # Archive the case
    arch_resp = client.patch(f"/api/cases/{case_id}/archive")
    assert arch_resp.status_code == 200
    assert arch_resp.json()["status"] == "archived"

    runs_before = client.get(f"/api/cases/{case_id}/logs/runs").json()["total"]
    events_before = client.get(f"/api/cases/{case_id}/logs/events").json()["total"]
    rejected_before = client.get(f"/api/cases/{case_id}/logs/rejected").json()["total"]
    acts_before = client.get("/api/activity", params={"case_id": case_id}).json()["total"]

    # Attempt to reprocess already-processed evidence and process unprocessed evidence -> HTTP 409
    reproc = client.post(f"/api/evidence/{csv_ev['id']}/process")
    assert reproc.status_code == 409
    assert "archived" in reproc.json()["message"].lower()

    new_proc = client.post(f"/api/evidence/{unproc_ev['id']}/process")
    assert new_proc.status_code == 409
    assert "archived" in new_proc.json()["message"].lower()

    # Zero new runs, events, rejected rows, or processing activity logs created
    assert client.get(f"/api/cases/{case_id}/logs/runs").json()["total"] == runs_before
    assert client.get(f"/api/cases/{case_id}/logs/events").json()["total"] == events_before
    assert client.get(f"/api/cases/{case_id}/logs/rejected").json()["total"] == rejected_before
    assert client.get("/api/activity", params={"case_id": case_id}).json()["total"] == acts_before

    # Existing normalized events, read-only timeline/analysis, and integrity verification stay available
    assert client.get(f"/api/cases/{case_id}/timeline").status_code == 200
    assert client.get(f"/api/cases/{case_id}/detections").status_code == 200
    assert client.get(f"/api/cases/{case_id}/correlations").status_code == 200
    assert client.post(f"/api/evidence/{csv_ev['id']}/verify").status_code == 200
