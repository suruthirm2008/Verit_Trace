"""Comprehensive backend tests for Phase 2 Module 6: Suspicious Activity Detection."""

from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.schemas.detections import DetectionThresholds
from app.services.detection_engine import (
    EngineAuthEvent,
    EngineEvidenceRef,
    run_detection_engine,
)
from app.utils.hashing import compute_sha256_file
from app.utils.storage import resolve_evidence_path

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASET_DIR = REPO_ROOT / "test-datasets" / "phase1"


def _create_case(client: TestClient, title: str = "Suspicious Activity Case") -> str:
    resp = client.post(
        "/api/cases",
        json={
            "title": title,
            "description": "Testing deterministic auth anomaly detection rules.",
            "investigation_scope": "Authentication event logs.",
            "source_information": "Phase 2 Module 6 pytest suite",
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


def _upload_bytes(
    client: TestClient,
    case_id: str,
    filename: str,
    raw: bytes,
    mime: str = "application/json",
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


def _make_auth_record(
    event_id: str,
    ts: str,
    account: str,
    host: str,
    outcome: str,
    *,
    source_ip: str | None = "203.0.113.10",
    event_type: str = "login",
    action: str = "interactive_login",
    details: str = "Synthetic event.",
) -> dict:
    rec: dict[str, object] = {
        "event_id": event_id,
        "timestamp": ts,
        "host": host,
        "account": account,
        "action": action,
        "outcome": outcome,
        "event_type": event_type,
        "resource": "workstation",
        "details": details,
        "record_origin": "original",
        "source_reference": f"src={event_id}",
    }
    if source_ip is not None:
        rec["source_ip"] = source_ip
    return rec


def test_all_seven_rules_thresholds_and_main_dataset_cross_file_collapse(
    client: TestClient,
) -> None:
    case_id = _create_case(client, "Main Dataset Detection & Cross-File Collapse")
    csv_ev = _upload_dataset(client, case_id, "main/auth_events_v1.csv", "text/csv")
    json_ev = _upload_dataset(client, case_id, "main/auth_events_v1.json", "application/json")
    _process(client, csv_ev["id"])
    _process(client, json_ev["id"])

    resp1 = client.get(f"/api/cases/{case_id}/detections")
    assert resp1.status_code == 200, resp1.text
    data1 = resp1.json()
    resp2 = client.get(f"/api/cases/{case_id}/detections")
    data2 = resp2.json()

    # Deterministic finding IDs & order across repeated runs
    assert [f["finding_id"] for f in data1["findings"]] == [
        f["finding_id"] for f in data2["findings"]
    ]

    # Cross-file identical copies collapsed (48 raw -> 24 evaluated, 24 collapsed)
    summary = data1["summary"]
    assert summary["raw_auth_events_count"] == 48
    assert summary["evaluated_auth_events_count"] == 24
    assert summary["collapsed_cross_file_copies_count"] == 24
    assert summary["cross_file_conflict_events_count"] == 0

    by_rule: dict[str, list[dict]] = {}
    for f in data1["findings"]:
        by_rule.setdefault(f["rule_id"], []).append(f)

    # AUTH-R1: EMP-901 has 3 failures (AUTH-9008..9010) within 45s -> medium
    r1_901 = [f for f in by_rule["AUTH-R1"] if f["account"] == "EMP-901"]
    assert len(r1_901) == 1
    assert r1_901[0]["severity"] == "medium"
    assert r1_901[0]["supporting_event_ids"] == ["AUTH-9008", "AUTH-9009", "AUTH-9010"]
    # Both CSV and JSON evidence files remain linked even though counts collapsed!
    src_names = sorted(s["original_filename"] for s in r1_901[0]["evidence_sources"])
    assert src_names == ["auth_events_v1.csv", "auth_events_v1.json"]
    assert any("Collapsed" in n for n in r1_901[0]["uncertainty_notes"])

    # AUTH-R2: EMP-204 (AUTH-1001..1003) and EMP-901 (AUTH-9008..9011) -> high
    r2_accts = {f["account"]: f for f in by_rule["AUTH-R2"]}
    assert set(r2_accts.keys()) == {"EMP-204", "EMP-901"}
    assert r2_accts["EMP-204"]["severity"] == "high"
    assert r2_accts["EMP-204"]["supporting_event_ids"] == ["AUTH-1001", "AUTH-1002", "AUTH-1003"]
    assert r2_accts["EMP-901"]["severity"] == "high"
    assert r2_accts["EMP-901"]["supporting_event_ids"] == [
        "AUTH-9008",
        "AUTH-9009",
        "AUTH-9010",
        "AUTH-9011",
    ]
    # Negative control: EMP-902 (1 fail->success) and EMP-903 (1 fail->success) MUST NOT trigger AUTH-R2
    assert "EMP-902" not in r2_accts
    assert "EMP-903" not in r2_accts

    # AUTH-R3: EMP-901 has only 4 logins in 5m30s (logout excluded), so default threshold 5 does NOT fire
    assert "AUTH-R3" not in by_rule

    # AUTH-R4: Multi-IP accounts (EMP-901 has 3 IPs -> medium; EMP-204/902/903 have 2 IPs -> low)
    r4_map = {f["account"]: f for f in by_rule["AUTH-R4"]}
    assert r4_map["EMP-901"]["severity"] == "medium"
    assert len(r4_map["EMP-901"]["source_ips"]) == 3
    assert r4_map["EMP-204"]["severity"] == "low"
    assert r4_map["EMP-902"]["severity"] == "low"
    assert r4_map["EMP-903"]["severity"] == "low"

    # AUTH-R5: Multi-host accounts (EMP-901 has 3 hosts -> medium; EMP-902/903 have 2 -> low)
    r5_map = {f["account"]: f for f in by_rule["AUTH-R5"]}
    assert r5_map["EMP-901"]["severity"] == "medium"
    assert r5_map["EMP-902"]["severity"] == "low"
    assert r5_map["EMP-903"]["severity"] == "low"

    # AUTH-R6: Shared IPs (192.0.2.10 and 192.0.2.20) -> low with NAT caveat
    r6_ips = {f["source_ip"]: f for f in by_rule["AUTH-R6"]}
    assert set(r6_ips.keys()) == {"192.0.2.10", "192.0.2.20"}
    assert all(f["severity"] == "low" for f in r6_ips.values())
    assert all(any("NAT" in n for n in f["uncertainty_notes"]) for f in r6_ips.values())

    # No DQ-R1 on clean identical copies
    assert "DQ-R1" not in by_rule

    # Verify filter params & invalid threshold validation (422)
    high_only = client.get(f"/api/cases/{case_id}/detections", params={"severity": "high"}).json()
    assert high_only["summary"]["total_findings"] == 2
    assert all(f["severity"] == "high" for f in high_only["findings"])

    r1_only = client.get(
        f"/api/cases/{case_id}/detections",
        params={"rule_id": "AUTH-R1", "account": "EMP-901"},
    ).json()
    assert r1_only["summary"]["total_findings"] == 1

    bad_param = client.get(
        f"/api/cases/{case_id}/detections",
        params={"failed_login_threshold": 1},
    )
    assert bad_param.status_code == 422


def test_burst_window_boundaries_negative_controls_and_missing_ip_or_host(
    client: TestClient,
) -> None:
    # 1. Exact boundary & burst + high severity tests + negative control (1 fail -> 1 success)
    case_id = _create_case(client, "Boundaries & Negative Controls")
    records = [
        # Normal single typo then success -> ZERO AUTH-R1, AUTH-R2, AUTH-R3
        _make_auth_record("N-1", "2026-12-20T09:00:00Z", "normal_user", "WS-1", "failed", source_ip="192.0.2.1"),
        _make_auth_record("N-2", "2026-12-20T09:01:00Z", "normal_user", "WS-1", "success", source_ip="192.0.2.1"),
        _make_auth_record("N-3", "2026-12-20T10:00:00Z", "normal_user", "WS-1", "success", event_type="logout", action="session_logout", source_ip="192.0.2.1"),
        # Window boundary: 3 failures spanning 15m01s -> MUST NOT trigger AUTH-R1 at default 15m window
        _make_auth_record("B-1", "2026-12-20T11:00:00Z", "boundary_user", "WS-2", "failed", source_ip="192.0.2.2"),
        _make_auth_record("B-2", "2026-12-20T11:05:00Z", "boundary_user", "WS-2", "failed", source_ip="192.0.2.2"),
        _make_auth_record("B-3", "2026-12-20T11:15:01Z", "boundary_user", "WS-2", "failed", source_ip="192.0.2.2"),
        # Burst (6 logins in 4 minutes, 5 failed) -> AUTH-R1 high (>=5) + AUTH-R2 high + AUTH-R3 medium (>=5)
        _make_auth_record("H-1", "2026-12-20T12:00:00Z", "burst_user", "SRV-1", "failed", source_ip="198.51.100.9"),
        _make_auth_record("H-2", "2026-12-20T12:00:30Z", "burst_user", "SRV-1", "failed", source_ip="198.51.100.9"),
        _make_auth_record("H-3", "2026-12-20T12:01:00Z", "burst_user", "SRV-1", "failed", source_ip="198.51.100.9"),
        _make_auth_record("H-4", "2026-12-20T12:01:30Z", "burst_user", "SRV-1", "failed", source_ip="198.51.100.9"),
        _make_auth_record("H-5", "2026-12-20T12:02:00Z", "burst_user", "SRV-1", "failed", source_ip="198.51.100.9"),
        _make_auth_record("H-6", "2026-12-20T12:04:00Z", "burst_user", "SRV-1", "success", source_ip="198.51.100.9"),
        # Missing source_ip: 2 accounts with null IP -> MUST NOT trigger AUTH-R6; 2 fails -> success lowers AUTH-R2 to medium!
        _make_auth_record("M-1", "2026-12-20T14:00:00Z", "noip_a", "WS-5", "failed", source_ip=None),
        _make_auth_record("M-2", "2026-12-20T14:01:00Z", "noip_a", "WS-5", "failed", source_ip=None),
        _make_auth_record("M-3", "2026-12-20T14:02:00Z", "noip_a", "WS-5", "success", source_ip=None),
        _make_auth_record("M-4", "2026-12-20T14:03:00Z", "noip_b", "WS-6", "success", source_ip=None),
    ]
    ev = _upload_bytes(
        client,
        case_id,
        "boundary_tests.json",
        json.dumps({"schema_version": "1.0", "records": records}).encode("utf-8"),
    )
    _process(client, ev["id"])

    res = client.get(f"/api/cases/{case_id}/detections").json()
    assert res["summary"]["missing_source_ip_events_count"] == 4

    # Normal user & boundary user (15m01s) produce zero behavioral findings
    assert all("normal_user" not in f["accounts"] for f in res["findings"])
    assert all(
        not (f["rule_id"] == "AUTH-R1" and f["account"] == "boundary_user")
        for f in res["findings"]
    )

    # Raising window to 16m includes B-1..B-3? Wait B-3 is 15m01s after B-1 -> triggers!
    res_16 = client.get(
        f"/api/cases/{case_id}/detections",
        params={"failed_login_window_minutes": 16},
    ).json()
    assert any(
        f["rule_id"] == "AUTH-R1" and f["account"] == "boundary_user"
        for f in res_16["findings"]
    )

    # Burst user triggers merged single AUTH-R1 (high), AUTH-R2 (high), and AUTH-R3 (medium)
    burst_r1 = [f for f in res["findings"] if f["rule_id"] == "AUTH-R1" and f["account"] == "burst_user"]
    assert len(burst_r1) == 1
    assert burst_r1[0]["severity"] == "high"
    assert burst_r1[0]["event_count"] == 5

    burst_r3 = [f for f in res["findings"] if f["rule_id"] == "AUTH-R3" and f["account"] == "burst_user"]
    assert len(burst_r3) == 1
    assert burst_r3[0]["severity"] == "medium"
    assert burst_r3[0]["event_count"] == 6

    # Missing IP on noip_a lowers AUTH-R2 to 'medium' and NEVER creates AUTH-R6 grouping null IPs
    noip_r2 = [f for f in res["findings"] if f["rule_id"] == "AUTH-R2" and f["account"] == "noip_a"]
    assert len(noip_r2) == 1
    assert noip_r2[0]["severity"] == "medium"
    assert any("missing" in n.lower() for n in noip_r2[0]["uncertainty_notes"])
    assert all(f["rule_id"] != "AUTH-R6" for f in res["findings"])

    # Direct unit test of detection_engine: missing hosts are NEVER treated as matching values
    ev_ref = EngineEvidenceRef("ev-1", "a.json", "json", "vault://x", "verified", None, "a" * 64)
    now = datetime(2026, 12, 20, 15, 0, tzinfo=timezone.utc)
    nohost_events = [
        EngineAuthEvent("r1", "run1", False, "c1", None, "E1", now, now.isoformat(), "", "u1", "192.0.2.5", "login", "failed", "login", "auth", "", "", "orig", "s1", "unique", None, "fp1", None, (), now, "a" * 64, "idx=0", 0, ev_ref),
        EngineAuthEvent("r2", "run1", False, "c1", None, "E2", now, now.isoformat(), " ", "u1", "192.0.2.5", "login", "failed", "login", "auth", "", "", "orig", "s2", "unique", None, "fp2", None, (), now, "a" * 64, "idx=1", 1, ev_ref),
        EngineAuthEvent("r3", "run1", False, "c1", None, "E3", now, now.isoformat(), "", "u1", "192.0.2.5", "login", "success", "login", "auth", "", "", "orig", "s3", "unique", None, "fp3", None, (), now, "a" * 64, "idx=2", 2, ev_ref),
    ]
    unit_findings, unit_stats = run_detection_engine(
        case_id="c1",
        raw_events=nohost_events,
        thresholds=DetectionThresholds(),
    )
    assert unit_stats.missing_host_events_count == 3
    r2_nohost = [f for f in unit_findings if f.rule_id == "AUTH-R2"]
    assert len(r2_nohost) == 1
    assert r2_nohost[0].severity == "medium"
    assert all(f.rule_id != "AUTH-R5" for f in unit_findings)


def test_duplicates_conflicts_cross_file_conflicts_and_rejected_records(
    client: TestClient,
) -> None:
    case_id = _create_case(client, "Duplicates, Conflicts & Incomplete Data")
    dup_ev = _upload_dataset(client, case_id, "duplicates/test_duplicates.csv", "text/csv")
    mal_ev = _upload_dataset(client, case_id, "malformed/test_malformed.csv", "text/csv")
    _process(client, dup_ev["id"])
    mal_run = _process(client, mal_ev["id"])

    # Also upload two separate files sharing event_id X-CONFLICT with differing outcome (cross-file conflict)
    file_a = json.dumps(
        {
            "schema_version": "1.0",
            "records": [
                _make_auth_record("X-CONFLICT", "2026-12-20T16:00:00Z", "conflict_u", "WS-9", "failed", source_ip="192.0.2.90"),
                _make_auth_record("X-F2", "2026-12-20T16:01:00Z", "conflict_u", "WS-9", "failed", source_ip="192.0.2.90"),
            ],
        }
    ).encode("utf-8")
    file_b = json.dumps(
        {
            "schema_version": "1.0",
            "records": [
                _make_auth_record("X-CONFLICT", "2026-12-20T16:00:00Z", "conflict_u", "WS-9", "success", source_ip="192.0.2.90"),
            ],
        }
    ).encode("utf-8")
    ev_a = _upload_bytes(client, case_id, "conflict_a.json", file_a)
    ev_b = _upload_bytes(client, case_id, "conflict_b.json", file_b)
    _process(client, ev_a["id"])
    _process(client, ev_b["id"])

    data = client.get(f"/api/cases/{case_id}/detections").json()
    summary = data["summary"]
    assert summary["excluded_within_file_duplicates_count"] >= 1
    assert summary["conflict_auth_events_count"] >= 2  # within-file + cross-file
    assert summary["cross_file_conflict_events_count"] == 1
    assert summary["case_rejected_records_count"] == mal_run["rejected_count"]

    dq_findings = [f for f in data["findings"] if f["rule_id"] == "DQ-R1"]
    assert any(f["supporting_event_ids"] == ["X-CONFLICT"] and f["severity"] == "info" for f in dq_findings)

    # conflict_u has only 2 unique baseline failures (X-CONFLICT + X-F2) — conflicting X-CONFLICT copy MUST NOT inflate to 3!
    assert all(
        not (f["rule_id"] == "AUTH-R1" and f["account"] == "conflict_u")
        for f in data["findings"]
    )


def test_superseded_runs_case_isolation_archived_case_integrity_and_immutability(
    client: TestClient,
    test_settings: Settings,
) -> None:
    other_case_id = _create_case(client, "Isolated Other Case")
    case_id = _create_case(client, "Lifecycle & Integrity Case")
    unproc_ev = _upload_bytes(
        client,
        case_id,
        "pending.json",
        json.dumps({"records": [_make_auth_record("P-1", "2026-12-20T01:00:00Z", "p", "WS-0", "success")]}).encode("utf-8"),
    )
    ev = _upload_dataset(client, case_id, "main/auth_events_v1.json", "application/json")
    orig_sha = ev["sha256_hash"]

    # Process twice -> 1 superseded run
    _process(client, ev["id"])
    _process(client, ev["id"])

    default_res = client.get(f"/api/cases/{case_id}/detections").json()
    assert default_res["summary"]["raw_auth_events_count"] == 24
    assert default_res["summary"]["case_superseded_runs_count"] == 1
    assert default_res["summary"]["case_unprocessed_evidence_count"] == 1
    assert default_res["summary"]["unprocessed_evidence_filenames"] == [unproc_ev["original_filename"]]

    # Include superseded runs explicitly
    sup_res = client.get(
        f"/api/cases/{case_id}/detections",
        params={"include_superseded": "true"},
    ).json()
    assert sup_res["summary"]["raw_auth_events_count"] == 48
    assert sup_res["summary"]["collapsed_cross_file_copies_count"] == 24

    # Case isolation
    other_res = client.get(f"/api/cases/{other_case_id}/detections").json()
    assert other_res["summary"]["total_findings"] == 0
    assert other_res["summary"]["raw_auth_events_count"] == 0

    # Archive case -> still readable
    assert client.patch(f"/api/cases/{case_id}/archive").status_code == 200
    arch_res = client.get(f"/api/cases/{case_id}/detections").json()
    assert arch_res["case"]["status"] == "archived"
    assert arch_res["summary"]["total_findings"] == default_res["summary"]["total_findings"]

    # Verify stored bytes untouched before simulating tamper
    ev_dir = test_settings.evidence_storage_dir / case_id / ev["id"]
    stored_file = next(ev_dir.iterdir())
    stored_path = resolve_evidence_path(
        test_settings.evidence_storage_dir, case_id, ev["id"], stored_file.name
    )
    assert compute_sha256_file(stored_path) == orig_sha

    # Tamper & verify -> mismatch surfaced on case summary & per-finding uncertainty notes
    stored_path.write_bytes(stored_path.read_bytes() + b"\n ")
    assert client.post(f"/api/evidence/{ev['id']}/verify").json()["integrity_status"] == "mismatch"

    flagged_res = client.get(f"/api/cases/{case_id}/detections").json()
    assert flagged_res["summary"]["case_flagged_evidence_count"] == 1
    assert flagged_res["summary"]["flagged_evidence_filenames"] == [ev["original_filename"]]
    assert any(
        any("mismatch/missing" in n for n in f["uncertainty_notes"])
        for f in flagged_res["findings"]
    )
