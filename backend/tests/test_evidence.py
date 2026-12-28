"""Tests for CSV/JSON evidence upload, batch upload, duplicate detection, hashing, and verification."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]
PHASE1_DATASET_DIR = REPO_ROOT / "test-datasets" / "phase1"


def _create_case(client: TestClient, payload: dict[str, str], title: str | None = None) -> str:
    body = {**payload, **({"title": title} if title else {})}
    resp = client.post("/api/cases", json=body)
    assert resp.status_code == 201
    return resp.json()["id"]


def test_upload_csv_and_verify_integrity(
    client: TestClient,
    sample_case_payload: dict[str, str],
    test_settings: Settings,
) -> None:
    case_id = _create_case(client, sample_case_payload)
    csv_bytes = b"timestamp,host,event,user\n2026-12-01T10:00:00Z,bastion-01,ssh_failed,root\n"
    expected_hash = hashlib.sha256(csv_bytes).hexdigest()

    upload_resp = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("auth_events.csv", io.BytesIO(csv_bytes), "text/csv")},
    )
    assert upload_resp.status_code == 201
    evidence = upload_resp.json()
    evidence_id = evidence["id"]

    assert evidence["case_id"] == case_id
    assert evidence["original_filename"] == "auth_events.csv"
    assert evidence["file_type"] == "csv"
    assert evidence["file_size"] == len(csv_bytes)
    assert evidence["sha256_hash"] == expected_hash
    assert evidence["integrity_status"] == "verified"
    assert evidence["storage_reference"].startswith("vault://evidence/")
    # Ensure raw filesystem path is NOT exposed
    assert str(test_settings.evidence_storage_dir) not in json.dumps(evidence)

    # Confirm exact byte-for-byte preservation on disk
    vault_subdir = test_settings.evidence_storage_dir / case_id / evidence_id
    stored_file = next(vault_subdir.iterdir())
    assert stored_file.read_bytes() == csv_bytes

    # Verify via API
    verify_resp = client.post(f"/api/evidence/{evidence_id}/verify")
    assert verify_resp.status_code == 200
    result = verify_resp.json()
    assert result["matches"] is True
    assert result["computed_sha256"] == expected_hash
    assert result["integrity_status"] == "verified"

    # Archiving case preserves evidence
    assert client.patch(f"/api/cases/{case_id}/archive").status_code == 200
    list_resp = client.get(f"/api/cases/{case_id}/evidence")
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1


def test_upload_json_and_detect_tampering(
    client: TestClient,
    sample_case_payload: dict[str, str],
    test_settings: Settings,
) -> None:
    case_id = _create_case(client, sample_case_payload)
    json_bytes = json.dumps(
        [{"timestamp": "2026-12-01T11:00:00Z", "src_ip": "203.0.113.10", "event": "login"}]
    ).encode("utf-8")
    expected_hash = hashlib.sha256(json_bytes).hexdigest()

    # Include path-traversal prefix in untrusted client filename
    upload_resp = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("../../evil/network_log.json", io.BytesIO(json_bytes), "application/json")},
    )
    assert upload_resp.status_code == 201
    evidence = upload_resp.json()
    evidence_id = evidence["id"]
    assert evidence["original_filename"] == "network_log.json"
    assert evidence["file_type"] == "json"
    assert evidence["sha256_hash"] == expected_hash

    # Simulate tampering on disk inside vault
    vault_subdir = test_settings.evidence_storage_dir / case_id / evidence_id
    stored_files = list(vault_subdir.iterdir())
    assert len(stored_files) == 1
    stored_file: Path = stored_files[0]
    assert stored_file.name != "network_log.json"  # Generated safe filename
    stored_file.write_bytes(json_bytes + b" ")  # Tamper single trailing byte

    verify_resp = client.post(f"/api/evidence/{evidence_id}/verify")
    assert verify_resp.status_code == 200
    result = verify_resp.json()
    assert result["matches"] is False
    assert result["integrity_status"] == "mismatch"
    assert result["computed_sha256"] != expected_hash

    # Dashboard reflects integrity failure
    dash = client.get("/api/dashboard/summary").json()
    assert dash["integrity_breakdown"]["mismatch"] == 1


def test_detect_missing_evidence_file(
    client: TestClient,
    sample_case_payload: dict[str, str],
    test_settings: Settings,
) -> None:
    case_id = _create_case(client, sample_case_payload)
    csv_bytes = b"col1,col2\nval1,val2\n"
    upload_resp = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("sample.csv", io.BytesIO(csv_bytes), "text/csv")},
    )
    evidence_id = upload_resp.json()["id"]

    # Delete stored file from disk to simulate missing artifact
    vault_subdir = test_settings.evidence_storage_dir / case_id / evidence_id
    for item in vault_subdir.iterdir():
        item.unlink()

    verify_resp = client.post(f"/api/evidence/{evidence_id}/verify")
    assert verify_resp.status_code == 200
    result = verify_resp.json()
    assert result["matches"] is False
    assert result["integrity_status"] == "missing"
    assert result["computed_sha256"] is None


def test_reject_unsupported_invalid_and_oversized_uploads(
    client: TestClient,
    sample_case_payload: dict[str, str],
) -> None:
    case_id = _create_case(client, sample_case_payload)

    # Unsupported extension
    exe_resp = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("malware.exe", io.BytesIO(b"MZdata"), "application/octet-stream")},
    )
    assert exe_resp.status_code == 415

    # Invalid JSON syntax
    bad_json_resp = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("broken.json", io.BytesIO(b"{not valid json"), "application/json")},
    )
    assert bad_json_resp.status_code == 400

    # JSON scalar / empty structure / empty records
    for bad_name, bad_payload in [
        ("scalar.json", b"123"),
        ("empty_obj.json", b"{}"),
        ("empty_arr.json", b"[]"),
        ("empty_records.json", b'{"records": []}'),
        ("nonlist_records.json", b'{"records": "oops"}'),
    ]:
        r = client.post(
            f"/api/cases/{case_id}/evidence",
            files={"file": (bad_name, io.BytesIO(bad_payload), "application/json")},
        )
        assert r.status_code == 400

    # Empty CSV & header-only CSV
    empty_resp = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("empty.csv", io.BytesIO(b""), "text/csv")},
    )
    assert empty_resp.status_code == 400

    header_only_resp = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("header_only.csv", io.BytesIO(b"timestamp,host,account\n"), "text/csv")},
    )
    assert header_only_resp.status_code == 400

    # Oversized (>1 MB in test_settings)
    big_bytes = b"a,b\n" + (b"1,2\n" * 300_000)
    big_resp = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": ("huge.csv", io.BytesIO(big_bytes), "text/csv")},
    )
    assert big_resp.status_code == 413

    # Non-existent case
    missing_case_resp = client.post(
        "/api/cases/00000000-0000-0000-0000-000000000000/evidence",
        files={"file": ("ok.csv", io.BytesIO(b"a,b\n1,2\n"), "text/csv")},
    )
    assert missing_case_resp.status_code == 404

    # Non-existent evidence
    assert client.get("/api/evidence/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.post("/api/evidence/00000000-0000-0000-0000-000000000000/verify").status_code == 404


def test_single_file_duplicate_detection_same_case_vs_different_case(
    client: TestClient,
    sample_case_payload: dict[str, str],
) -> None:
    case_a = _create_case(client, sample_case_payload, title="Case Alpha")
    case_b = _create_case(client, sample_case_payload, title="Case Beta")

    raw_bytes = (PHASE1_DATASET_DIR / "main" / "auth_events_v1.csv").read_bytes()
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()

    first = client.post(
        f"/api/cases/{case_a}/evidence",
        files={"file": ("auth_events_v1.csv", io.BytesIO(raw_bytes), "text/csv")},
    )
    assert first.status_code == 201
    assert first.json()["sha256_hash"] == expected_sha

    # Duplicate upload (even with a different filename) into SAME case returns 409 Conflict
    dup_same_case = client.post(
        f"/api/cases/{case_a}/evidence",
        files={"file": ("renamed_copy.csv", io.BytesIO(raw_bytes), "text/csv")},
    )
    assert dup_same_case.status_code == 409
    assert dup_same_case.json()["error_code"] == "duplicate_evidence"
    assert client.get(f"/api/cases/{case_a}/evidence").json()["total"] == 1

    # Identical file uploaded into a DIFFERENT case must still succeed
    other_case = client.post(
        f"/api/cases/{case_b}/evidence",
        files={"file": ("auth_events_v1.csv", io.BytesIO(raw_bytes), "text/csv")},
    )
    assert other_case.status_code == 201
    assert other_case.json()["sha256_hash"] == expected_sha
    assert client.get(f"/api/cases/{case_b}/evidence").json()["total"] == 1


def test_batch_upload_valid_partial_success_and_intra_batch_duplicates(
    client: TestClient,
    sample_case_payload: dict[str, str],
    test_settings: Settings,
) -> None:
    case_id = _create_case(client, sample_case_payload, title="Batch Upload Case")

    csv_bytes = (PHASE1_DATASET_DIR / "main" / "auth_events_v1.csv").read_bytes()
    json_bytes = (PHASE1_DATASET_DIR / "main" / "auth_events_v1.json").read_bytes()
    truncated_bytes = (PHASE1_DATASET_DIR / "truncated" / "test_truncated.json").read_bytes()
    empty_bytes = (PHASE1_DATASET_DIR / "empty" / "test_empty.csv").read_bytes()

    # Batch 1: valid CSV + valid JSON + intra-batch duplicate of CSV + unsupported .exe + truncated JSON + empty CSV
    files = [
        ("files", ("auth_events_v1.csv", io.BytesIO(csv_bytes), "text/csv")),
        ("files", ("auth_events_v1.json", io.BytesIO(json_bytes), "application/json")),
        ("files", ("auth_events_duplicate_name.csv", io.BytesIO(csv_bytes), "text/csv")),
        ("files", ("malware.exe", io.BytesIO(b"MZ"), "application/octet-stream")),
        ("files", ("test_truncated.json", io.BytesIO(truncated_bytes), "application/json")),
        ("files", ("test_empty.csv", io.BytesIO(empty_bytes), "text/csv")),
    ]

    resp = client.post(f"/api/cases/{case_id}/evidence/batch", files=files)
    assert resp.status_code == 200, resp.text
    body = resp.json()

    assert body["case_id"] == case_id
    assert body["total_files"] == 6
    assert body["uploaded_count"] == 2
    assert body["duplicate_count"] == 1
    assert body["failed_count"] == 3

    statuses = [r["status"] for r in body["results"]]
    assert statuses == ["uploaded", "uploaded", "duplicate", "rejected", "rejected", "rejected"]

    # Duplicate result points to the first stored evidence record
    first_id = body["results"][0]["evidence"]["id"]
    dup_item = body["results"][2]
    assert dup_item["existing_evidence_id"] == first_id
    assert dup_item["existing_original_filename"] == "auth_events_v1.csv"
    assert dup_item["sha256_hash"] == hashlib.sha256(csv_bytes).hexdigest()

    # Partial success: valid CSV and JSON persisted intact in DB and byte-for-byte on disk
    stored_list = client.get(f"/api/cases/{case_id}/evidence").json()
    assert stored_list["total"] == 2

    csv_ev = body["results"][0]["evidence"]
    json_ev = body["results"][1]["evidence"]
    csv_disk = next((test_settings.evidence_storage_dir / case_id / csv_ev["id"]).iterdir())
    json_disk = next((test_settings.evidence_storage_dir / case_id / json_ev["id"]).iterdir())
    assert csv_disk.read_bytes() == csv_bytes
    assert json_disk.read_bytes() == json_bytes

    # Batch 2: re-uploading auth_events_v1.json into the same case detects cross-request duplicate
    resp2 = client.post(
        f"/api/cases/{case_id}/evidence/batch",
        files=[("files", ("auth_events_v1.json", io.BytesIO(json_bytes), "application/json"))],
    )
    assert resp2.status_code == 200
    assert resp2.json()["duplicate_count"] == 1
    assert resp2.json()["uploaded_count"] == 0
    assert client.get(f"/api/cases/{case_id}/evidence").json()["total"] == 2


def test_batch_upload_guards_max_files_and_archived_case(
    client: TestClient,
    sample_case_payload: dict[str, str],
) -> None:
    case_id = _create_case(client, sample_case_payload, title="Batch Guards")

    # 21 files exceeds max 20 limit -> 400
    too_many = [
        ("files", (f"f_{i}.csv", io.BytesIO(f"col\n{i}\n".encode()), "text/csv"))
        for i in range(21)
    ]
    too_many_resp = client.post(f"/api/cases/{case_id}/evidence/batch", files=too_many)
    assert too_many_resp.status_code == 400

    # Oversized file inside a batch fails individually without blocking valid file
    big_bytes = b"a,b\n" + (b"1,2\n" * 300_000)
    mixed = [
        ("files", ("valid.csv", io.BytesIO(b"a,b\n1,2\n"), "text/csv")),
        ("files", ("too_big.csv", io.BytesIO(big_bytes), "text/csv")),
    ]
    oversize_resp = client.post(f"/api/cases/{case_id}/evidence/batch", files=mixed)
    assert oversize_resp.status_code == 200
    assert oversize_resp.json()["uploaded_count"] == 1
    assert oversize_resp.json()["failed_count"] == 1
    assert oversize_resp.json()["results"][1]["error_code"] == "payload_too_large"

    # Archived case rejects batch uploads with 409
    assert client.patch(f"/api/cases/{case_id}/archive").status_code == 200
    arch_resp = client.post(
        f"/api/cases/{case_id}/evidence/batch",
        files=[("files", ("new.csv", io.BytesIO(b"a,b\n3,4\n"), "text/csv"))],
    )
    assert arch_resp.status_code == 409

    # Missing case returns 404
    missing_resp = client.post(
        "/api/cases/00000000-0000-0000-0000-000000000000/evidence/batch",
        files=[("files", ("new.csv", io.BytesIO(b"a,b\n3,4\n"), "text/csv"))],
    )
    assert missing_resp.status_code == 404
