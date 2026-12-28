"""Comprehensive backend tests for Phase 2 Module 8: Evidence Explorer."""

from __future__ import annotations

import io
import json
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings
from app.models.activity_log import ActivityLog
from app.models.evidence import Evidence, IntegrityStatus
from app.utils.hashing import compute_sha256_bytes, compute_sha256_file
from app.utils.storage import resolve_evidence_path

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASET_DIR = REPO_ROOT / "test-datasets" / "phase1"


def _create_case(client: TestClient, title: str = "Evidence Explorer Case") -> str:
    resp = client.post(
        "/api/cases",
        json={
            "title": title,
            "description": "Testing read-only Evidence Explorer dossier and bounded previews.",
            "investigation_scope": "CSV and JSON evidence artifacts.",
            "source_information": "Phase 2 Module 8 pytest suite",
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


def _insert_direct_evidence(
    test_engine,
    test_settings: Settings,
    *,
    case_id: str,
    evidence_id: str,
    original_filename: str,
    stored_filename: str,
    file_type: str,
    raw_bytes: bytes | None,
    integrity_status: str = IntegrityStatus.UNVERIFIED.value,
    recorded_sha256: str | None = None,
) -> str:
    """Seed edge-case evidence rows (empty, truncated, missing, unverified, traversal)."""
    sha = recorded_sha256 or compute_sha256_bytes(raw_bytes or b"")
    if raw_bytes is not None and "/" not in stored_filename and "\\" not in stored_filename:
        target = test_settings.evidence_storage_dir / case_id / evidence_id / stored_filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw_bytes)

    SessionLocal = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    with SessionLocal() as db:
        db.add(
            Evidence(
                id=evidence_id,
                case_id=case_id,
                original_filename=original_filename,
                stored_filename=stored_filename,
                file_type=file_type,
                file_size=len(raw_bytes) if raw_bytes is not None else 123,
                sha256_hash=sha,
                storage_reference=f"vault://evidence/{case_id}/{evidence_id}",
                integrity_status=integrity_status,
            )
        )
        db.commit()
    return sha


def test_explorer_listing_pagination_sorting_and_dossier_cross_module_links(
    client: TestClient,
) -> None:
    case_a = _create_case(client, "Explorer Case A")
    case_b = _create_case(client, "Explorer Case B")

    csv_ev = _upload_dataset(client, case_a, "main/auth_events_v1.csv", "text/csv")
    json_ev = _upload_dataset(client, case_a, "main/auth_events_v1.json", "application/json")
    other_ev = _upload_dataset(client, case_b, "non-auth/non_auth_original_records.csv", "text/csv")

    # Process csv_ev only -> json_ev remains unprocessed
    proc = client.post(f"/api/evidence/{csv_ev['id']}/process")
    assert proc.status_code == 200, proc.text

    # Listing filtered to processed vs unprocessed
    proc_list = client.get(
        "/api/explorer/evidence",
        params={"case_id": case_a, "processed_state": "processed"},
    ).json()
    assert proc_list["total"] == 1
    assert proc_list["items"][0]["id"] == csv_ev["id"]
    assert proc_list["items"][0]["is_processed"] is True
    assert proc_list["items"][0]["normalized_events_count"] == 24

    unproc_list = client.get(
        "/api/explorer/evidence",
        params={"case_id": case_a, "processed_state": "unprocessed"},
    ).json()
    assert unproc_list["total"] == 1
    assert unproc_list["items"][0]["id"] == json_ev["id"]
    assert unproc_list["items"][0]["is_processed"] is False

    # Pagination & sorting
    p1 = client.get(
        "/api/explorer/evidence",
        params={"sort_by": "original_filename", "sort_order": "asc", "page": 1, "page_size": 2},
    ).json()
    assert p1["total"] == 3
    assert p1["total_pages"] == 2
    assert len(p1["items"]) == 2
    assert p1["items"][0]["original_filename"] <= p1["items"][1]["original_filename"]

    # Unified dossier for processed csv_ev connects Modules 4/5/6/7
    detail_resp = client.get(
        f"/api/explorer/evidence/{csv_ev['id']}",
        params={"case_id": case_a},
    )
    assert detail_resp.status_code == 200, detail_resp.text
    detail = detail_resp.json()
    assert detail["case"]["id"] == case_a
    assert detail["timeline_summary"]["total_events"] == 24
    assert detail["timeline_summary"]["earliest_timestamp_utc"] is not None
    assert len(detail["processing_runs"]) == 1
    assert len(detail["detection_findings"]) >= 1
    assert any(f["rule_id"] == "AUTH-R2" for f in detail["detection_findings"])
    assert len(detail["recent_activities"]) >= 1
    assert "not yet implemented" in detail["access_control_note"].lower()
    # Zero OS filesystem paths exposed
    raw_json = json.dumps(detail)
    assert "storage/evidence" not in raw_json
    assert "OneDrive" not in raw_json

    # Case-boundary enforcement: querying csv_ev with case_b or other_ev with case_a -> 404
    assert (
        client.get(f"/api/explorer/evidence/{csv_ev['id']}", params={"case_id": case_b}).status_code
        == 404
    )
    assert (
        client.get(f"/api/explorer/evidence/{other_ev['id']}/preview", params={"case_id": case_a}).status_code
        == 404
    )

    # Confirm NO raw file download endpoint exists
    assert client.get(f"/api/explorer/evidence/{csv_ev['id']}/download").status_code == 404


def test_csv_and_json_bounded_previews_and_size_limits(client: TestClient) -> None:
    case_id = _create_case(client, "Bounded Preview Case")

    # 120-row CSV (exceeds 50 rows/page cap)
    csv_lines = ["event_id,account,details"]
    for i in range(120):
        csv_lines.append(f"EV-{i:03d},user_{i},{'x' * 30}")
    big_csv = ("\n".join(csv_lines) + "\n").encode("utf-8")
    csv_ev = _upload_bytes(client, case_id, "large_120_rows.csv", big_csv, "text/csv")

    p1_resp = client.get(
        f"/api/explorer/evidence/{csv_ev['id']}/preview",
        params={"page": 1, "page_size": 50},
    )
    assert p1_resp.status_code == 200, p1_resp.text
    assert p1_resp.headers["x-content-type-options"] == "nosniff"
    assert p1_resp.headers["cache-control"] == "no-store"
    p1 = p1_resp.json()
    assert p1["preview_mode"] == "csv_table"
    assert p1["columns"] == ["event_id", "account", "details"]
    assert len(p1["rows"]) == 50
    assert p1["total_rows_or_items"] == 120
    assert p1["total_pages"] == 3
    assert p1["truncated"] is True
    assert p1["matches_recorded_sha256"] is True

    p3 = client.get(
        f"/api/explorer/evidence/{csv_ev['id']}/preview",
        params={"page": 3, "page_size": 50},
    ).json()
    assert len(p3["rows"]) == 20
    assert p3["rows"][0][0] == "EV-100"

    # 60-item JSON records[] exceeding 25 items/page cap (verify server clamps page_size=50 -> 25!)
    json_records = [{"event_id": f"J-{i:03d}", "payload": "y" * 20} for i in range(60)]
    big_json = json.dumps({"schema_version": "1.0", "records": json_records}).encode("utf-8")
    json_ev = _upload_bytes(client, case_id, "large_60_items.json", big_json, "application/json")

    jp1 = client.get(
        f"/api/explorer/evidence/{json_ev['id']}/preview",
        params={"page": 1, "page_size": 50},
    ).json()
    assert jp1["preview_mode"] == "json_records"
    assert jp1["page_size"] == 25  # clamped strictly to MAX_JSON_ITEMS_PER_PAGE
    assert len(jp1["json_items"]) == 25
    assert jp1["total_rows_or_items"] == 60
    assert jp1["total_pages"] == 3
    assert jp1["truncated"] is True

    # >128 KB raw text excerpt capped cleanly at 131072 bytes
    huge_csv_lines = ["id,text"] + [f"{i},{'A' * 1500}" for i in range(120)]
    huge_bytes = ("\n".join(huge_csv_lines) + "\n").encode("utf-8")
    assert len(huge_bytes) > 128 * 1024
    huge_ev = _upload_bytes(client, case_id, "huge_raw.csv", huge_bytes, "text/csv")
    raw_prev = client.get(
        f"/api/explorer/evidence/{huge_ev['id']}/preview",
        params={"mode": "raw"},
    ).json()
    assert raw_prev["preview_mode"] == "raw_text"
    assert raw_prev["raw_excerpt_bytes"] == 128 * 1024
    assert raw_prev["truncated"] is True
    assert raw_prev["observed_bytes_sha256"] == compute_sha256_bytes(huge_bytes)


def test_preview_edge_cases_and_strict_no_mutation_guarantee(
    client: TestClient,
    test_engine,
    test_settings: Settings,
    monkeypatch,
) -> None:
    case_id = _create_case(client, "Edge Cases & Immutability")

    # Seed empty, truncated JSON, malformed CSV, missing file, and path-traversal stored_filename
    empty_id = "11111111-1111-4111-8111-111111111111"
    trunc_id = "22222222-2222-4222-8222-222222222222"
    mal_csv_id = "33333333-3333-4333-8333-333333333333"
    missing_id = "44444444-4444-4444-8444-444444444444"
    trav_id = "55555555-5555-4555-8555-555555555555"

    _insert_direct_evidence(
        test_engine,
        test_settings,
        case_id=case_id,
        evidence_id=empty_id,
        original_filename="test_empty.csv",
        stored_filename="empty.csv",
        file_type="csv",
        raw_bytes=(DATASET_DIR / "empty/test_empty.csv").read_bytes(),
        integrity_status="unverified",
    )
    _insert_direct_evidence(
        test_engine,
        test_settings,
        case_id=case_id,
        evidence_id=trunc_id,
        original_filename="test_truncated.json",
        stored_filename="truncated.json",
        file_type="json",
        raw_bytes=(DATASET_DIR / "truncated/test_truncated.json").read_bytes(),
        integrity_status="unverified",
    )
    _insert_direct_evidence(
        test_engine,
        test_settings,
        case_id=case_id,
        evidence_id=mal_csv_id,
        original_filename="test_malformed.csv",
        stored_filename="malformed.csv",
        file_type="csv",
        raw_bytes=(DATASET_DIR / "malformed/test_malformed.csv").read_bytes(),
        integrity_status="unverified",
    )
    _insert_direct_evidence(
        test_engine,
        test_settings,
        case_id=case_id,
        evidence_id=missing_id,
        original_filename="missing.json",
        stored_filename="missing.json",
        file_type="json",
        raw_bytes=None,
        integrity_status="unverified",
        recorded_sha256="f" * 64,
    )
    _insert_direct_evidence(
        test_engine,
        test_settings,
        case_id=case_id,
        evidence_id=trav_id,
        original_filename="traversal.json",
        stored_filename="../escape.json",
        file_type="json",
        raw_bytes=None,
        integrity_status="unverified",
        recorded_sha256="e" * 64,
    )

    # Filter unverified in listing
    unver_list = client.get(
        "/api/explorer/evidence",
        params={"case_id": case_id, "integrity_status": "unverified"},
    ).json()
    assert unver_list["total"] == 5

    # Empty CSV
    empty_prev = client.get(f"/api/explorer/evidence/{empty_id}/preview").json()
    assert empty_prev["file_state"] == "available"
    assert "empty" in empty_prev["parse_warning"].lower()

    # Truncated JSON falls back cleanly to raw excerpt
    trunc_prev = client.get(f"/api/explorer/evidence/{trunc_id}/preview").json()
    assert trunc_prev["preview_mode"] == "raw_text"
    assert "truncated" in trunc_prev["parse_warning"].lower()
    assert trunc_prev["raw_excerpt"] != ""

    # Malformed CSV previews cleanly with ragged column warning
    mal_prev = client.get(f"/api/explorer/evidence/{mal_csv_id}/preview").json()
    assert mal_prev["preview_mode"] == "csv_table"
    assert mal_prev["matches_recorded_sha256"] is True

    # Missing file returns file_state='missing' WITHOUT altering DB status
    miss_prev = client.get(f"/api/explorer/evidence/{missing_id}/preview").json()
    assert miss_prev["file_state"] == "missing"
    assert miss_prev["db_integrity_status"] == "unverified"

    # Path traversal blocked safely as file_state='inaccessible'
    trav_prev = client.get(f"/api/explorer/evidence/{trav_id}/preview").json()
    assert trav_prev["file_state"] == "inaccessible"
    assert "vault" in trav_prev["parse_warning"].lower()

    # Simulated OS permission error returns file_state='inaccessible' WITHOUT mutating DB status
    real_open = Path.open

    def deny_malformed(self: Path, *args, **kwargs):
        if self.name == "malformed.csv":
            raise PermissionError("Simulated access denied")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", deny_malformed)
    inacc_prev = client.get(f"/api/explorer/evidence/{mal_csv_id}/preview").json()
    monkeypatch.undo()
    assert inacc_prev["file_state"] == "inaccessible"
    assert inacc_prev["db_integrity_status"] == "unverified"
    assert "inaccessible" in inacc_prev["parse_warning"].lower()
    assert "not modified" in inacc_prev["hash_comparison_note"].lower()

    # Tampered evidence preview MUST detect mismatch in memory WITHOUT mutating DB status or activity_logs
    tamper_ev = _upload_dataset(client, case_id, "main/auth_events_v1.csv", "text/csv")
    orig_sha = tamper_ev["sha256_hash"]
    ev_dir = test_settings.evidence_storage_dir / case_id / tamper_ev["id"]
    stored_file = next(ev_dir.iterdir())
    stored_path = resolve_evidence_path(
        test_settings.evidence_storage_dir, case_id, tamper_ev["id"], stored_file.name
    )
    assert compute_sha256_file(stored_path) == orig_sha
    tampered_bytes = stored_path.read_bytes() + b"\n# tampered"
    stored_path.write_bytes(tampered_bytes)

    SessionLocal = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    with SessionLocal() as db:
        act_before = db.query(ActivityLog).count()

    t_prev = client.get(f"/api/explorer/evidence/{tamper_ev['id']}/preview").json()
    assert t_prev["file_state"] == "mismatch"
    assert t_prev["matches_recorded_sha256"] is False
    assert t_prev["observed_bytes_sha256"] == compute_sha256_bytes(tampered_bytes)
    assert t_prev["db_integrity_status"] == "verified"  # UNCHANGED by preview!
    assert "not modified" in t_prev["hash_comparison_note"].lower()

    # Confirm DB rows and activity_logs count are completely untouched after all previews
    with SessionLocal() as db:
        assert db.query(ActivityLog).count() == act_before
        assert db.get(Evidence, tamper_ev["id"]).integrity_status == "verified"
        assert db.get(Evidence, missing_id).integrity_status == "unverified"


def test_preview_bounded_streaming_raw_and_oversized_or_deep_json_fallbacks(
    client: TestClient,
    test_engine,
    test_settings: Settings,
    monkeypatch,
) -> None:
    case_id = _create_case(client, "Bounded Streaming Case")

    # 1. Verify raw preview never calls unbounded handle.read() (size=None/-1)
    csv_ev = _upload_dataset(client, case_id, "main/auth_events_v1.csv", "text/csv")
    read_sizes: list[int | None] = []
    real_open = Path.open

    class _TrackingReader:
        def __init__(self, inner) -> None:
            self._inner = inner

        def read(self, size: int = -1):
            read_sizes.append(size)
            return self._inner.read(size)

        def __enter__(self):
            self._inner.__enter__()
            return self

        def __exit__(self, *args):
            return self._inner.__exit__(*args)

    def _tracked_open(self: Path, mode="r", *args, **kwargs):
        handle = real_open(self, mode, *args, **kwargs)
        if "b" in mode and self.parent.name == csv_ev["id"]:
            return _TrackingReader(handle)
        return handle

    monkeypatch.setattr(Path, "open", _tracked_open)
    raw_resp = client.get(
        f"/api/explorer/evidence/{csv_ev['id']}/preview",
        params={"mode": "raw"},
    )
    monkeypatch.undo()
    assert raw_resp.status_code == 200
    assert read_sizes
    assert all(sz is not None and sz > 0 for sz in read_sizes)
    assert raw_resp.json()["matches_recorded_sha256"] is True

    # 2. JSON exceeding min(max_upload_size_bytes, 5 MiB) falls back cleanly to 128 KB raw excerpt
    # test_settings.max_upload_size_mb == 1 -> cap is 1 MiB
    oversized_json_id = "66666666-6666-4666-8666-666666666666"
    pad_len = (1024 * 1024) + 2048
    big_json_bytes = json.dumps({"records": [{"blob": "Z" * pad_len}]}).encode("utf-8")
    big_sha = _insert_direct_evidence(
        test_engine,
        test_settings,
        case_id=case_id,
        evidence_id=oversized_json_id,
        original_filename="oversized.json",
        stored_filename="oversized.json",
        file_type="json",
        raw_bytes=big_json_bytes,
        integrity_status="unverified",
    )
    big_prev = client.get(f"/api/explorer/evidence/{oversized_json_id}/preview").json()
    assert big_prev["preview_mode"] == "raw_text"
    assert big_prev["raw_excerpt_bytes"] == 128 * 1024
    assert big_prev["truncated"] is True
    assert big_prev["observed_bytes_sha256"] == big_sha
    assert big_prev["matches_recorded_sha256"] is True
    assert "structured preview limit" in (big_prev["parse_warning"] or "").lower()
    assert big_prev["db_integrity_status"] == "unverified"

    # 3. Deeply nested JSON triggering RecursionError falls back cleanly to raw excerpt
    from app.services import explorer_service

    deep_json_id = "77777777-7777-4777-8777-777777777777"
    deep_bytes = (b"[" * 1200) + b"1" + (b"]" * 1200)
    deep_sha = _insert_direct_evidence(
        test_engine,
        test_settings,
        case_id=case_id,
        evidence_id=deep_json_id,
        original_filename="deep.json",
        stored_filename="deep.json",
        file_type="json",
        raw_bytes=deep_bytes,
        integrity_status="unverified",
    )

    def _raise_recursion(_text: str):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(explorer_service.json, "loads", _raise_recursion)
    deep_resp = client.get(f"/api/explorer/evidence/{deep_json_id}/preview")
    monkeypatch.undo()
    assert deep_resp.status_code == 200
    deep_prev = deep_resp.json()
    assert deep_prev["preview_mode"] == "raw_text"
    assert deep_prev["observed_bytes_sha256"] == deep_sha
    assert "nesting depth" in (deep_prev["parse_warning"] or "").lower()
    assert deep_prev["db_integrity_status"] == "unverified"
