"""Comprehensive backend tests for Phase 1 Person 4: Evidence Integrity, History & Manifests."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings
from app.models.evidence import Evidence, IntegrityStatus
from app.services import integrity_service

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASET_DIR = REPO_ROOT / "test-datasets" / "phase1"


def _create_case(client: TestClient, title: str = "Integrity Audit Case") -> str:
    resp = client.post(
        "/api/cases",
        json={
            "title": title,
            "description": "Testing SHA-256 integrity history, inaccessible errors, and manifests.",
            "investigation_scope": "Workstation WS-104 and server artifacts.",
            "source_information": "Phase 1 Person 4 test suite",
        },
    )
    assert resp.status_code == 201
    return resp.json()["id"]


def _upload_bytes(client: TestClient, case_id: str, filename: str, raw: bytes, mime: str) -> dict:
    resp = client.post(
        f"/api/cases/{case_id}/evidence",
        files={"file": (filename, io.BytesIO(raw), mime)},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_repeated_verification_preserves_history_and_never_modifies_bytes(
    client: TestClient,
    test_settings: Settings,
) -> None:
    case_id = _create_case(client, "Repeated History Case")
    original_bytes = (DATASET_DIR / "main" / "auth_events_v1.csv").read_bytes()
    tampered_bytes = (DATASET_DIR / "tampered" / "test_tampered_copy.csv").read_bytes()
    expected_sha = hashlib.sha256(original_bytes).hexdigest()

    ev = _upload_bytes(client, case_id, "auth_events_v1.csv", original_bytes, "text/csv")
    ev_id = ev["id"]
    stored_file: Path = next((test_settings.evidence_storage_dir / case_id / ev_id).iterdir())

    # 1. Initial explicit verification -> verified
    v1 = client.post(f"/api/evidence/{ev_id}/verify")
    assert v1.status_code == 200
    b1 = v1.json()
    assert b1["matches"] is True
    assert b1["integrity_status"] == "verified"
    assert b1["check_outcome"] == "verified"
    assert b1["computed_sha256"] == expected_sha
    assert b1["check_id"]
    assert stored_file.read_bytes() == original_bytes

    # 2. Simulate 1-byte tampering using test_tampered_copy.csv -> mismatch
    stored_file.write_bytes(tampered_bytes)
    v2 = client.post(f"/api/evidence/{ev_id}/verify")
    assert v2.status_code == 200
    b2 = v2.json()
    assert b2["matches"] is False
    assert b2["integrity_status"] == "mismatch"
    assert b2["check_outcome"] == "mismatch"
    assert b2["recorded_sha256"] == expected_sha
    assert b2["computed_sha256"] == hashlib.sha256(tampered_bytes).hexdigest()

    # 3. Restore original bytes and verify again -> verified
    stored_file.write_bytes(original_bytes)
    v3 = client.post(f"/api/evidence/{ev_id}/verify")
    assert v3.status_code == 200
    b3 = v3.json()
    assert b3["matches"] is True
    assert b3["integrity_status"] == "verified"
    assert stored_file.read_bytes() == original_bytes

    # Confirm all 3 history rows are preserved permanently (ordered newest first)
    hist_resp = client.get(f"/api/evidence/{ev_id}/integrity/history")
    assert hist_resp.status_code == 200
    hist = hist_resp.json()
    assert hist["total"] == 3
    assert [item["check_outcome"] for item in hist["items"]] == [
        "verified",
        "mismatch",
        "verified",
    ]
    assert [item["id"] for item in hist["items"]] == [b3["check_id"], b2["check_id"], b1["check_id"]]
    assert all(item["trigger_source"] == "single_verify" for item in hist["items"])
    assert all(item["recorded_sha256"] == expected_sha for item in hist["items"])


def test_inaccessible_and_missing_outcomes_preserve_canonical_status_enum(
    client: TestClient,
    test_settings: Settings,
    monkeypatch,
) -> None:
    case_id = _create_case(client, "Inaccessible & Missing Case")
    raw_bytes = b"ts,host\n2026-12-25T00:00:00Z,ws-1\n"
    ev = _upload_bytes(client, case_id, "sample.csv", raw_bytes, "text/csv")
    ev_id = ev["id"]

    # Simulate PermissionError during file read
    def _raise_perm(_path: Path) -> str:
        raise PermissionError("Simulated OS read denial")

    monkeypatch.setattr(integrity_service, "compute_sha256_file", _raise_perm)
    inacc_resp = client.post(f"/api/evidence/{ev_id}/verify")
    assert inacc_resp.status_code == 200
    inacc = inacc_resp.json()
    assert inacc["matches"] is False
    # Canonical Evidence.integrity_status must remain within the 4 canonical values
    assert inacc["integrity_status"] == "unverified"
    assert inacc["check_outcome"] == "inaccessible"
    assert inacc["computed_sha256"] is None

    # Verify DB Evidence row stayed within canonical 4 values and file bytes unchanged
    ev_row = client.get(f"/api/evidence/{ev_id}").json()
    assert ev_row["integrity_status"] == "unverified"
    stored_file: Path = next((test_settings.evidence_storage_dir / case_id / ev_id).iterdir())
    assert stored_file.read_bytes() == raw_bytes

    # Remove file -> missing outcome
    monkeypatch.undo()
    stored_file.unlink()
    miss_resp = client.post(f"/api/evidence/{ev_id}/verify")
    assert miss_resp.status_code == 200
    assert miss_resp.json()["integrity_status"] == "missing"
    assert miss_resp.json()["check_outcome"] == "missing"

    # Case history filter by check_outcome=inaccessible
    hist = client.get(
        f"/api/cases/{case_id}/integrity/history",
        params={"check_outcome": "inaccessible"},
    ).json()
    assert hist["total"] == 1
    assert hist["items"][0]["check_outcome"] == "inaccessible"


def test_inaccessible_preserves_mismatch_and_last_verified_at_only_advances_on_hash_comparison(
    client: TestClient,
    test_engine,
    test_settings: Settings,
    monkeypatch,
) -> None:
    case_id = _create_case(client, "Mismatch Preservation & Timestamp Case")
    original_bytes = b"timestamp,host,account\n2026-12-25T00:00:00Z,ws-1,alice\n"
    ev = _upload_bytes(client, case_id, "preserve.csv", original_bytes, "text/csv")
    ev_id = ev["id"]
    stored_file: Path = next((test_settings.evidence_storage_dir / case_id / ev_id).iterdir())

    # 1. Tamper file and verify -> status='mismatch', record timestamp t_mismatch
    stored_file.write_bytes(original_bytes + b"#tampered\n")
    v_mismatch = client.post(f"/api/evidence/{ev_id}/verify").json()
    assert v_mismatch["integrity_status"] == "mismatch"
    assert v_mismatch["check_outcome"] == "mismatch"
    t_mismatch = client.get(f"/api/evidence/{ev_id}").json()["last_verified_at"]
    assert t_mismatch is not None

    # 2. Simulate transient PermissionError -> must preserve mismatch & NOT advance last_verified_at
    def _raise_perm(_path: Path) -> str:
        raise PermissionError("Transient OS denial")

    monkeypatch.setattr(integrity_service, "compute_sha256_file", _raise_perm)
    v_inacc = client.post(f"/api/evidence/{ev_id}/verify").json()
    monkeypatch.undo()
    assert v_inacc["check_outcome"] == "inaccessible"
    assert v_inacc["matches"] is False
    assert v_inacc["computed_sha256"] is None
    assert v_inacc["integrity_status"] == "mismatch"
    ev_after_inacc = client.get(f"/api/evidence/{ev_id}").json()
    assert ev_after_inacc["integrity_status"] == "mismatch"
    assert ev_after_inacc["last_verified_at"] == t_mismatch

    # 3. Remove file -> status updates to 'missing', last_verified_at stays t_mismatch
    stored_file.unlink()
    v_missing = client.post(f"/api/evidence/{ev_id}/verify").json()
    assert v_missing["check_outcome"] == "missing"
    assert v_missing["integrity_status"] == "missing"
    ev_after_missing = client.get(f"/api/evidence/{ev_id}").json()
    assert ev_after_missing["integrity_status"] == "missing"
    assert ev_after_missing["last_verified_at"] == t_mismatch

    # All 3 verification attempts are preserved permanently in IntegrityCheckRecord
    hist = client.get(f"/api/evidence/{ev_id}/integrity/history").json()
    assert hist["total"] == 3
    assert [item["check_outcome"] for item in hist["items"]] == [
        "missing",
        "inaccessible",
        "mismatch",
    ]

    # 4. Unverified artifact with last_verified_at=None stays None on inaccessible/missing
    ev2 = _upload_bytes(client, case_id, "never_verified.csv", b"a,b\n1,2\n", "text/csv")
    SessionLocal = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    with SessionLocal() as db:
        row = db.get(Evidence, ev2["id"])
        assert row is not None
        row.integrity_status = IntegrityStatus.UNVERIFIED.value
        row.last_verified_at = None
        db.commit()

    ev2_file: Path = next((test_settings.evidence_storage_dir / case_id / ev2["id"]).iterdir())
    monkeypatch.setattr(integrity_service, "compute_sha256_file", _raise_perm)
    client.post(f"/api/evidence/{ev2['id']}/verify")
    monkeypatch.undo()
    ev2_after_inacc = client.get(f"/api/evidence/{ev2['id']}").json()
    assert ev2_after_inacc["integrity_status"] == "unverified"
    assert ev2_after_inacc["last_verified_at"] is None

    ev2_file.unlink()
    client.post(f"/api/evidence/{ev2['id']}/verify")
    ev2_after_miss = client.get(f"/api/evidence/{ev2['id']}").json()
    assert ev2_after_miss["integrity_status"] == "missing"
    assert ev2_after_miss["last_verified_at"] is None
    assert client.get(f"/api/evidence/{ev2['id']}/integrity/history").json()["total"] == 2


def test_case_batch_verify_all_evidence_and_archived_preservation(
    client: TestClient,
    test_settings: Settings,
) -> None:
    case_id = _create_case(client, "Case Batch Verify")

    csv_bytes = (DATASET_DIR / "main" / "auth_events_v1.csv").read_bytes()
    json_bytes = (DATASET_DIR / "main" / "auth_events_v1.json").read_bytes()
    extra_bytes = b"ts,msg\n2026-12-25T00:00:00Z,ok\n"

    ev_ok = _upload_bytes(client, case_id, "auth_events_v1.csv", csv_bytes, "text/csv")
    ev_tamper = _upload_bytes(client, case_id, "auth_events_v1.json", json_bytes, "application/json")
    ev_missing = _upload_bytes(client, case_id, "missing.csv", extra_bytes, "text/csv")

    # Tamper one file and delete one file
    tamper_path = next((test_settings.evidence_storage_dir / case_id / ev_tamper["id"]).iterdir())
    tamper_path.write_bytes(json_bytes + b"\n")
    missing_path = next((test_settings.evidence_storage_dir / case_id / ev_missing["id"]).iterdir())
    missing_path.unlink()

    # Batch verify all evidence in the case
    batch_resp = client.post(f"/api/cases/{case_id}/integrity/verify")
    assert batch_resp.status_code == 200, batch_resp.text
    summary = batch_resp.json()
    assert summary["case_id"] == case_id
    assert summary["total_checked"] == 3
    assert summary["verified_count"] == 1
    assert summary["mismatch_count"] == 1
    assert summary["missing_count"] == 1
    assert summary["inaccessible_count"] == 0

    # History contains 3 rows tagged with case_batch_verify
    hist = client.get(f"/api/cases/{case_id}/integrity/history").json()
    assert hist["total"] == 3
    assert all(item["trigger_source"] == "case_batch_verify" for item in hist["items"])

    # Activity log captures integrity.case_verified
    acts = client.get(
        "/api/activity",
        params={"case_id": case_id, "action": "integrity.case_verified"},
    ).json()
    assert acts["total"] == 1

    # Archiving case still allows read-only integrity verification of preserved evidence
    assert client.patch(f"/api/cases/{case_id}/archive").status_code == 200
    arch_verify = client.post(f"/api/cases/{case_id}/integrity/verify")
    assert arch_verify.status_code == 200
    assert arch_verify.json()["total_checked"] == 3

    # Verified file bytes never altered
    ok_path = next((test_settings.evidence_storage_dir / case_id / ev_ok["id"]).iterdir())
    assert ok_path.read_bytes() == csv_bytes

    # Missing case returns 404
    assert client.post("/api/cases/00000000-0000-0000-0000-000000000000/integrity/verify").status_code == 404


def test_manifest_generation_distinguishes_recorded_vs_verified_hashes_and_never_auto_verifies(
    client: TestClient,
    test_engine,
    test_settings: Settings,
) -> None:
    case_id = _create_case(client, "Manifest Export Case")
    csv_bytes = (DATASET_DIR / "main" / "auth_events_v1.csv").read_bytes()
    json_bytes = (DATASET_DIR / "main" / "auth_events_v1.json").read_bytes()

    ev1 = _upload_bytes(client, case_id, "auth_events_v1.csv", csv_bytes, "text/csv")
    ev2 = _upload_bytes(client, case_id, "auth_events_v1.json", json_bytes, "application/json")

    # Set ev2 explicitly to 'unverified' with no last_verified_at to prove manifest never auto-verifies
    SessionLocal = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    with SessionLocal() as db:
        row = db.get(Evidence, ev2["id"])
        assert row is not None
        row.integrity_status = IntegrityStatus.UNVERIFIED.value
        row.last_verified_at = None
        db.commit()

    # Explicitly verify ev1 ONLY
    client.post(f"/api/evidence/{ev1['id']}/verify")

    # Preview JSON manifest (no export activity log yet)
    json_manifest_resp = client.get(f"/api/cases/{case_id}/integrity/manifest")
    assert json_manifest_resp.status_code == 200
    manifest = json_manifest_resp.json()

    assert manifest["manifest_version"] == "1.0"
    assert manifest["hash_algorithm"] == "SHA-256"
    assert manifest["case"]["id"] == case_id
    assert manifest["integrity_summary"] == {
        "total_evidence": 2,
        "verified": 1,
        "mismatch": 0,
        "missing": 0,
        "unverified": 1,
    }
    assert len(manifest["manifest_sha256"]) == 64

    # Must NEVER expose OS filesystem paths or stored_filename
    serialized = json.dumps(manifest)
    assert str(test_settings.evidence_storage_dir) not in serialized
    assert "stored_filename" not in serialized

    items_by_id = {item["evidence_id"]: item for item in manifest["evidence_items"]}
    # ev1 has BOTH recorded_sha256 and latest_verified_sha256 from explicit check
    assert items_by_id[ev1["id"]]["recorded_sha256"] == ev1["sha256_hash"]
    assert items_by_id[ev1["id"]]["latest_verified_sha256"] == ev1["sha256_hash"]
    assert items_by_id[ev1["id"]]["latest_check_outcome"] == "verified"

    # ev2 has recorded_sha256 ONLY; latest_verified_sha256 is null and status stays unverified!
    assert items_by_id[ev2["id"]]["recorded_sha256"] == ev2["sha256_hash"]
    assert items_by_id[ev2["id"]]["latest_verified_sha256"] is None
    assert items_by_id[ev2["id"]]["latest_check_outcome"] is None
    assert items_by_id[ev2["id"]]["integrity_status"] == "unverified"
    assert client.get(f"/api/evidence/{ev2['id']}").json()["integrity_status"] == "unverified"

    # Download JSON manifest -> sets Content-Disposition and records activity
    dl_json = client.get(
        f"/api/cases/{case_id}/integrity/manifest",
        params={"format": "json", "download": "true"},
    )
    assert dl_json.status_code == 200
    assert "attachment;" in dl_json.headers.get("content-disposition", "")
    assert ".json" in dl_json.headers.get("content-disposition", "")

    # Download SHA256SUMS.txt manifest -> exact `<hash>  <filename>` lines
    dl_sums = client.get(
        f"/api/cases/{case_id}/integrity/manifest",
        params={"format": "sha256sums", "download": "true"},
    )
    assert dl_sums.status_code == 200
    assert "SHA256SUMS.txt" in dl_sums.headers.get("content-disposition", "")
    assert dl_sums.headers.get("x-manifest-hash-source") == "recorded_sha256"
    lines = [line for line in dl_sums.text.splitlines() if line.strip()]
    assert lines == [
        f"{ev1['sha256_hash']}  auth_events_v1.csv",
        f"{ev2['sha256_hash']}  auth_events_v1.json",
    ]

    # Confirm manifest generation did not create any verification record for ev2
    assert client.get(f"/api/evidence/{ev2['id']}/integrity/history").json()["total"] == 0
    assert client.get(f"/api/evidence/{ev2['id']}").json()["integrity_status"] == "unverified"

    # Activity logs captured 2 explicit manifest exports
    export_acts = client.get(
        "/api/activity",
        params={"case_id": case_id, "action": "integrity.manifest_exported"},
    ).json()
    assert export_acts["total"] == 2


def test_manifest_openapi_documents_json_and_text_plain_responses(client: TestClient) -> None:
    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    spec = openapi.json()
    manifest_op = spec["paths"]["/api/cases/{case_id}/integrity/manifest"]["get"]
    content = manifest_op["responses"]["200"]["content"]
    assert "application/json" in content
    assert "text/plain" in content
    assert content["text/plain"]["schema"]["type"] == "string"
    json_schema = content["application/json"]["schema"]
    assert "$ref" in json_schema
    ref_name = json_schema["$ref"].split("/")[-1]
    assert ref_name == "EvidenceManifestResponse"
    assert ref_name in spec["components"]["schemas"]
