"""Comprehensive backend tests for Phase 2 Module 7: Event Correlation."""

from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.schemas.correlation import CorrelationThresholds
from app.services.correlation_engine import (
    CorrEvidenceRef,
    CorrNormalizedEvent,
    run_correlation_engine,
)
from app.utils.hashing import compute_sha256_file
from app.utils.storage import resolve_evidence_path

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASET_DIR = REPO_ROOT / "test-datasets" / "phase1"


def _create_case(client: TestClient, title: str = "Event Correlation Case") -> str:
    resp = client.post(
        "/api/cases",
        json={
            "title": title,
            "description": "Testing deterministic cross-category event correlation.",
            "investigation_scope": "Auth, file-access, network, and integrity-check events.",
            "source_information": "Phase 2 Module 7 pytest suite",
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


def _make_record(
    event_id: str,
    ts: str,
    *,
    account: str = "EMP-204",
    host: str = "WS-104",
    source_ip: str | None = "203.0.113.24",
    event_type: str = "file_access",
    action: str = "read",
    outcome: str = "success",
    resource: str = "Finance/Q4_Budget.xlsx",
    details: str = "Synthetic correlation event.",
) -> dict:
    rec: dict[str, object] = {
        "event_id": event_id,
        "timestamp": ts,
        "host": host,
        "account": account,
        "action": action,
        "outcome": outcome,
        "event_type": event_type,
        "resource": resource,
        "details": details,
        "record_origin": "original",
        "source_reference": f"src={event_id}",
    }
    if source_ip is not None:
        rec["source_ip"] = source_ip
    return rec


def _synthetic_full_incident_json() -> bytes:
    """12-record multi-category incident matching exact non_auth_original_records.csv rows."""
    return json.dumps(
        {
            "schema_version": "1.0",
            "records": [
                _make_record("AUTH-1001", "2026-12-20T18:42:11Z", event_type="login", action="interactive_login", outcome="failed", resource="workstation", details="Failed authentication; synthetic demo event."),
                _make_record("AUTH-1002", "2026-12-20T18:44:03Z", event_type="login", action="interactive_login", outcome="failed", resource="workstation", details="Second failed authentication; synthetic demo event."),
                _make_record("AUTH-1003", "2026-12-20T18:47:29Z", event_type="login", action="interactive_login", outcome="success", resource="workstation", details="Successful login after earlier failures; synthetic demo event."),
                _make_record("FILE-2001", "2026-12-20T18:51:16Z", event_type="file_access", action="read", outcome="success", resource="Finance/Q4_Budget.xlsx", details="File opened; synthetic demo event."),
                _make_record("FILE-2002", "2026-12-20T18:54:40Z", event_type="file_access", action="read", outcome="success", resource="HR/Staff_Records.csv", details="File read; synthetic demo event."),
                _make_record("FILE-2003", "2026-12-20T19:02:08Z", event_type="file_access", action="modify", outcome="success", resource="Finance/Q4_Budget.xlsx", details="File modification recorded; synthetic demo event."),
                _make_record("FILE-2004", "2026-12-20T19:07:52Z", event_type="file_access", action="read", outcome="denied", resource="Legal/Contract_Draft.pdf", details="Access denied by file permissions; synthetic demo event."),
                _make_record("NET-3001", "2026-12-20T19:15:33Z", event_type="network_activity", action="outbound_connection", outcome="blocked", resource="198.51.100.18", details="Connection blocked by firewall policy; synthetic demo event."),
                _make_record("AUTH-1004", "2026-12-20T20:11:06Z", event_type="logout", action="session_logout", outcome="success", resource="workstation", details="User session ended; synthetic demo event."),
                _make_record("AUTH-1005", "2026-12-21T00:26:19Z", source_ip="192.0.2.45", event_type="login", action="interactive_login", outcome="failed", resource="workstation", details="Login attempt from a different documentation-range IP; synthetic demo event."),
                _make_record("FILE-2005", "2026-12-21T00:31:44Z", source_ip="192.0.2.45", event_type="file_access", action="read", outcome="denied", resource="HR/Staff_Records.csv", details="File access denied; synthetic demo event."),
                _make_record("SYS-4001", "2026-12-21T05:58:02Z", source_ip="127.0.0.1", event_type="integrity_check", action="collection_complete", outcome="success", resource="evidence_dataset", details="Synthetic dataset collection marker; not a real system event."),
            ],
        }
    ).encode("utf-8")


def test_full_multi_category_correlation_and_cross_file_collapse(client: TestClient) -> None:
    case_id = _create_case(client, "Full Incident Correlation")
    full_ev = _upload_bytes(client, case_id, "incident_full.json", _synthetic_full_incident_json())
    non_auth_ev = _upload_dataset(client, case_id, "non-auth/non_auth_original_records.csv", "text/csv")
    _process(client, full_ev["id"])
    _process(client, non_auth_ev["id"])

    resp1 = client.get(f"/api/cases/{case_id}/correlations", params={"include_contextual_markers": "true"})
    assert resp1.status_code == 200, resp1.text
    data1 = resp1.json()
    data2 = client.get(f"/api/cases/{case_id}/correlations", params={"include_contextual_markers": "true"}).json()

    # Deterministic IDs & order
    assert [c["correlation_id"] for c in data1["correlations"]] == [
        c["correlation_id"] for c in data2["correlations"]
    ]
    assert [g["group_id"] for g in data1["candidate_groups"]] == [
        g["group_id"] for g in data2["candidate_groups"]
    ]

    summary = data1["summary"]
    assert summary["raw_events_count"] == 19  # 12 + 7 non-auth CSV
    assert summary["collapsed_cross_file_copies_count"] == 7
    assert summary["cross_file_conflict_events_count"] == 0

    # SYS-4001 isolated in contextual_markers (CORR-R7) and NOT in candidate groups
    assert summary["contextual_markers_count"] == 1
    assert data1["contextual_markers"][0]["event"]["event_id"] == "SYS-4001"
    assert all("SYS-4001" not in g["event_ids"] for g in data1["candidate_groups"])

    # Candidate group cleanly captures ONLY the AUTH-1003 session context (never AUTH-1005/FILE-2005!)
    assert len(data1["candidate_groups"]) == 1
    grp = data1["candidate_groups"][0]
    assert grp["event_ids"] == [
        "AUTH-1003",
        "FILE-2001",
        "FILE-2002",
        "FILE-2003",
        "FILE-2004",
        "NET-3001",
        "AUTH-1004",
    ]
    assert "AUTH-1005" not in grp["event_ids"]
    assert "FILE-2005" not in grp["event_ids"]
    assert grp["actual_span_seconds"] <= grp["max_group_span_minutes"] * 60
    assert len(grp["linked_finding_ids"]) >= 1  # Module 6 AUTH-R2 anchor!

    by_rule: dict[str, list[dict]] = {}
    for lnk in data1["correlations"]:
        by_rule.setdefault(lnk["rule_id"], []).append(lnk)

    # CORR-R1: FILE-2001 -> FILE-2003 directly_observed; FILE-2002 -> FILE-2005 weak_ambiguous
    r1_budget = [
        l for l in by_rule["CORR-R1"]
        if l["source_event"]["event_id"] == "FILE-2001" and l["target_event"]["event_id"] == "FILE-2003"
    ]
    assert len(r1_budget) == 1
    assert r1_budget[0]["base_confidence_tier"] == "directly_observed"

    r1_hr = [
        l for l in by_rule["CORR-R1"]
        if l["source_event"]["event_id"] == "FILE-2002" and l["target_event"]["event_id"] == "FILE-2005"
    ]
    assert len(r1_hr) == 1
    assert r1_hr[0]["base_confidence_tier"] == "weak_ambiguous"

    # CORR-R3: AUTH-1005 (failed) near FILE-2005 (denied) = weak_ambiguous
    assert any(
        l["source_event"]["event_id"] == "AUTH-1005"
        and l["target_event"]["event_id"] == "FILE-2005"
        and l["base_confidence_tier"] == "weak_ambiguous"
        for l in by_rule["CORR-R3"]
    )

    # CORR-R4: FILE-2001..2004 -> NET-3001 = possible_review with exfiltration caution
    assert any(
        l["target_event"]["event_id"] == "NET-3001"
        and "exfiltration" in l["caution_note"].lower()
        for l in by_rule["CORR-R4"]
    )

    # CORR-R5: Module 6 anchor linked explicitly
    assert len(by_rule["CORR-R5"]) >= 1

    # No OS paths leaked anywhere in serialized JSON
    raw_json_str = json.dumps(data1)
    assert "storage/evidence" not in raw_json_str
    assert "OneDrive" not in raw_json_str


def test_cross_file_identical_collapse_preserves_all_evidence_refs(client: TestClient) -> None:
    case_id = _create_case(client, "Exact Cross-File Collapse")
    raw_a = json.dumps(
        {
            "schema_version": "1.0",
            "records": [
                _make_record("CF-1", "2026-12-20T10:00:00Z", action="read", resource="Docs/Plan.txt"),
                _make_record("CF-2", "2026-12-20T10:05:00Z", action="modify", resource="Docs/Plan.txt"),
            ],
        }
    ).encode("utf-8")
    raw_b = json.dumps(
        {
            "schema_version": "1.0",
            "records": [
                _make_record("CF-1", "2026-12-20T10:00:00Z", action="read", resource="Docs/Plan.txt"),
            ],
        }
    ).encode("utf-8")
    ev_a = _upload_bytes(client, case_id, "source_alpha.json", raw_a)
    ev_b = _upload_bytes(client, case_id, "source_beta.json", raw_b)
    _process(client, ev_a["id"])
    _process(client, ev_b["id"])

    data = client.get(f"/api/cases/{case_id}/correlations").json()
    assert data["summary"]["raw_events_count"] == 3
    assert data["summary"]["evaluated_events_count"] == 2
    assert data["summary"]["collapsed_cross_file_copies_count"] == 1
    assert data["summary"]["cross_file_conflict_events_count"] == 0

    r1 = [l for l in data["correlations"] if l["rule_id"] == "CORR-R1"]
    assert len(r1) == 1
    src_names = sorted(s["original_filename"] for s in r1[0]["evidence_sources"])
    assert src_names == ["source_alpha.json", "source_beta.json"]
    assert r1[0]["source_event"]["collapsed_copy_count"] == 1
    assert r1[0]["source_event"]["collapsed_from_files"] == ["source_alpha.json", "source_beta.json"]


def test_negative_controls_ip_validation_loopback_and_bounded_group_span(
    client: TestClient,
) -> None:
    case_id = _create_case(client, "Negative Controls & Network IP Validation")
    records = [
        # Two completely unrelated events 1 minute apart -> 0 links
        _make_record("U-1", "2026-12-20T09:00:00Z", account="alice", host="WS-1", source_ip="192.0.2.1", event_type="login", action="interactive_login", outcome="success", resource="ws"),
        _make_record("U-2", "2026-12-20T09:01:00Z", account="bob", host="WS-2", source_ip="198.51.100.2", event_type="file_access", action="read", outcome="success", resource="Reports/A.pdf"),
        # Network resource with hostname, URL, port, malformed string, loopback -> MUST NOT trigger CORR-R6
        _make_record("N-HOST", "2026-12-20T10:00:00Z", account="carol", host="WS-3", source_ip="203.0.113.5", event_type="network_activity", action="outbound", outcome="blocked", resource="evil.example.com"),
        _make_record("N-URL", "2026-12-20T10:01:00Z", account="carol", host="WS-3", source_ip="203.0.113.5", event_type="network_activity", action="outbound", outcome="blocked", resource="https://198.51.100.2/data"),
        _make_record("N-PORT", "2026-12-20T10:02:00Z", account="carol", host="WS-3", source_ip="203.0.113.5", event_type="network_activity", action="outbound", outcome="blocked", resource="198.51.100.2:443"),
        _make_record("N-LOOP", "2026-12-20T10:03:00Z", account="carol", host="WS-3", source_ip="203.0.113.5", event_type="network_activity", action="outbound", outcome="blocked", resource="127.0.0.1"),
        _make_record("LOOP-SRC", "2026-12-20T10:04:00Z", account="dave", host="WS-4", source_ip="127.0.0.1", event_type="login", action="interactive_login", outcome="success", resource="ws"),
        # Valid non-loopback IP reference -> triggers CORR-R6 (weak_ambiguous)
        _make_record("N-VALID", "2026-12-20T10:05:00Z", account="carol", host="WS-3", source_ip="203.0.113.5", event_type="network_activity", action="outbound", outcome="blocked", resource="198.51.100.2"),
        # Missing source_ip events must never match each other
        _make_record("NOIP-1", "2026-12-20T11:00:00Z", account="eve", host="WS-5", source_ip=None, event_type="login", action="interactive_login", outcome="success", resource="ws"),
        _make_record("NOIP-2", "2026-12-20T11:05:00Z", account="eve", host="WS-5", source_ip=None, event_type="file_access", action="read", outcome="success", resource="X.txt"),
    ]
    ev = _upload_bytes(client, case_id, "controls.json", json.dumps({"schema_version": "1.0", "records": records}).encode("utf-8"))
    _process(client, ev["id"])

    data = client.get(f"/api/cases/{case_id}/correlations").json()
    assert data["summary"]["missing_source_ip_events_count"] == 2
    assert data["summary"]["total_candidate_groups"] == 0  # No session group from weak or missing-IP links!

    r6 = [l for l in data["correlations"] if l["rule_id"] == "CORR-R6"]
    assert len(r6) == 1
    assert r6[0]["confidence_tier"] == "weak_ambiguous"
    assert {r6[0]["source_event"]["event_id"], r6[0]["target_event"]["event_id"]} == {"N-VALID", "U-2"}

    # Ensure NO link connects U-1 & U-2 or NOIP-1 & NOIP-2
    for lnk in data["correlations"]:
        if lnk["target_event"] is None:
            continue
        pair = {lnk["source_event"]["event_id"], lnk["target_event"]["event_id"]}
        assert pair != {"U-1", "U-2"}
        assert pair != {"NOIP-1", "NOIP-2"}

    # Pure engine test for bounded max_group_span_minutes preventing unlimited transitive chaining
    ev_ref = CorrEvidenceRef("ev-x", "chain.json", "json", "vault://x", "verified", None, "b" * 64)
    t0 = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    # 3 file_access events on same resource spaced 50m apart (total span = 100m > max_group_span_minutes=60m)
    chain_events = [
        CorrNormalizedEvent("r1", "run1", False, "c1", None, "C-1", t0, t0.isoformat(), "WS-1", "u1", "203.0.113.9", "read", "success", "file_access", "non_auth", "Doc.pdf", "", "orig", "s1", "unique", None, "fp1", None, (), t0, "b" * 64, "idx=0", 0, ev_ref),
        CorrNormalizedEvent("r2", "run1", False, "c1", None, "C-2", t0.replace(minute=50), t0.replace(minute=50).isoformat(), "WS-1", "u1", "203.0.113.9", "read", "success", "file_access", "non_auth", "Doc.pdf", "", "orig", "s2", "unique", None, "fp2", None, (), t0, "b" * 64, "idx=1", 1, ev_ref),
        CorrNormalizedEvent("r3", "run1", False, "c1", None, "C-3", t0.replace(hour=13, minute=40), t0.replace(hour=13, minute=40).isoformat(), "WS-1", "u1", "203.0.113.9", "modify", "success", "file_access", "non_auth", "Doc.pdf", "", "orig", "s3", "unique", None, "fp3", None, (), t0, "b" * 64, "idx=2", 2, ev_ref),
    ]
    _, groups, _, _, _ = run_correlation_engine(
        case_id="c1",
        raw_events=chain_events,
        detection_findings=[],
        thresholds=CorrelationThresholds(resource_window_minutes=60, max_group_span_minutes=60),
    )
    assert len(groups) == 1
    assert groups[0].event_ids == ["C-1", "C-2"]  # C-3 blocked by max_group_span_minutes=60!
    assert groups[0].actual_span_seconds == 3000


def test_conflicts_duplicates_superseded_isolation_integrity_and_immutability(
    client: TestClient,
    test_settings: Settings,
) -> None:
    other_case_id = _create_case(client, "Isolated Case")
    case_id = _create_case(client, "Conflicts & Lifecycle Case")

    # Cross-file conflict + clean file processed twice (superseded run)
    ev_a = _upload_bytes(
        client,
        case_id,
        "c_a.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "records": [
                    _make_record("CONF-1", "2026-12-20T14:00:00Z", event_type="login", action="interactive_login", outcome="failed", resource="ws"),
                    _make_record("OK-1", "2026-12-20T14:05:00Z", event_type="file_access", action="read", outcome="success", resource="Secret.pdf"),
                ],
            }
        ).encode("utf-8"),
    )
    ev_b = _upload_bytes(
        client,
        case_id,
        "c_b.json",
        json.dumps(
            {
                "schema_version": "1.0",
                "records": [
                    _make_record("CONF-1", "2026-12-20T14:00:00Z", event_type="login", action="interactive_login", outcome="success", resource="ws"),
                ],
            }
        ).encode("utf-8"),
    )
    orig_sha = ev_a["sha256_hash"]
    _process(client, ev_a["id"])
    _process(client, ev_a["id"])  # superseded run created
    _process(client, ev_b["id"])

    dup_ev = _upload_dataset(client, case_id, "duplicates/test_duplicates.csv", "text/csv")
    _process(client, dup_ev["id"])

    res = client.get(f"/api/cases/{case_id}/correlations").json()
    assert res["summary"]["case_superseded_runs_count"] == 1
    assert res["summary"]["excluded_within_file_duplicates_count"] >= 1
    assert res["summary"]["cross_file_conflict_events_count"] == 1
    assert res["summary"]["contradictory_or_missing_count"] >= 1

    # Conflicting CONF-1 must appear under CORR-DQ and NEVER bridge OK-1 into a candidate group
    assert any(l["rule_id"] == "CORR-DQ" and l["source_event"]["event_id"] == "CONF-1" for l in res["correlations"])
    assert all("CONF-1" not in g["event_ids"] for g in res["candidate_groups"])

    # Case isolation
    other = client.get(f"/api/cases/{other_case_id}/correlations").json()
    assert other["summary"]["total_correlations"] == 0
    assert other["summary"]["total_candidate_groups"] == 0

    # Validation & 404
    assert client.get(f"/api/cases/{case_id}/correlations", params={"max_group_span_minutes": 0}).status_code == 422
    assert client.get("/api/cases/00000000-0000-0000-0000-000000000000/correlations").status_code == 404

    # Original file untouched before simulated tamper
    ev_dir = test_settings.evidence_storage_dir / case_id / ev_a["id"]
    stored_file = next(ev_dir.iterdir())
    stored_path = resolve_evidence_path(test_settings.evidence_storage_dir, case_id, ev_a["id"], stored_file.name)
    assert compute_sha256_file(stored_path) == orig_sha

    # Tamper & verify -> flagged mismatch downgrades links touching ev_a to contradictory_or_missing
    stored_path.write_bytes(stored_path.read_bytes() + b"\n ")
    assert client.post(f"/api/evidence/{ev_a['id']}/verify").json()["integrity_status"] == "mismatch"

    flagged = client.get(f"/api/cases/{case_id}/correlations").json()
    assert flagged["summary"]["case_flagged_evidence_count"] == 1
    assert flagged["summary"]["flagged_evidence_filenames"] == ["c_a.json"]
    assert flagged["summary"]["total_candidate_groups"] == 0
