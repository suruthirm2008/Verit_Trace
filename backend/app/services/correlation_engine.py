"""Pure, deterministic, zero-I/O Event Correlation engine (Phase 2 Module 7).

Correlates normalized authentication, file-access, network-activity, and
integrity-check events strictly within one investigation case, without claiming
unsupported causality, compromise, or data exfiltration.

Key safeguards:
- Cross-file identical copies collapse ONLY when both `event_id` and
  `canonical_fingerprint` match, preserving references to all originating files.
- Conflicting records (within-file or cross-file differing fingerprint on the same
  `event_id`) are never merged, never bridge candidate groups, and are emitted
  explicitly under `CORR-DQ` (`contradictory_or_missing`).
- Missing/blank account, host, IP, or resource fields never count as matches.
- `network_activity.resource` is parsed strictly with `ipaddress.ip_address(...)`;
  hostnames, URLs, ports, and malformed strings are never treated as IP matches.
- Loopback (`127.0.0.0/8`, `::1`) and unspecified (`0.0.0.0`, `::`) addresses are
  excluded from IP-based correlation anchors.
- `integrity_check` markers are isolated as `contextual_markers` (CORR-R7) and
  excluded from behavioral chains.
- Candidate groups merge ONLY `directly_observed` and `possible_review` links
  sharing the exact `(account, host, non-null non-loopback source_ip)` context
  AND obeying `max_group_span_minutes` (no unlimited transitive merging).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from app.schemas.correlation import (
    CandidateIncidentGroup,
    ContextualMarkerItem,
    CorrelationDetectionAnchor,
    CorrelationEventRef,
    CorrelationEvidenceSource,
    CorrelationLink,
    CorrelationThresholds,
)
from app.schemas.detections import DetectionFinding
from app.schemas.log_processing import ProcessingWarning

MAX_CORRELATION_LINKS = 2000

CONFIDENCE_RANK: dict[str, int] = {
    "directly_observed": 4,
    "possible_review": 3,
    "weak_ambiguous": 2,
    "contradictory_or_missing": 1,
}

ALL_CORR_RULE_IDS: tuple[str, ...] = (
    "CORR-R1",
    "CORR-R2",
    "CORR-R3",
    "CORR-R4",
    "CORR-R5",
    "CORR-R6",
    "CORR-R7",
    "CORR-DQ",
)

LOGIN_TYPES = frozenset({"login", "auth", "authentication", "session_auth"})
LOGOUT_TYPES = frozenset({"logout", "session_logout"})


@dataclass(frozen=True)
class CorrEvidenceRef:
    """Read-only evidence artifact snapshot."""

    evidence_id: str
    original_filename: str
    file_type: str
    storage_reference: str
    integrity_status: str
    last_verified_at: datetime | None
    current_recorded_sha256: str


@dataclass(frozen=True)
class CorrNormalizedEvent:
    """Normalized event input (auth or non-auth) passed to the pure correlation engine."""

    id: str
    ingestion_run_id: str
    run_is_superseded: bool
    case_id: str
    external_case_id: str | None
    event_id: str
    timestamp_utc: datetime
    raw_timestamp: str
    host: str
    account: str
    source_ip: str | None
    action: str
    outcome: str
    event_type: str
    event_category: str
    resource: str
    details: str
    record_origin: str
    source_reference: str
    duplicate_status: str
    duplicate_of_event_id: str | None
    canonical_fingerprint: str
    conflict_details: str | None
    warnings: tuple[ProcessingWarning, ...]
    created_at: datetime
    evidence_sha256: str
    source_row_or_index: str
    record_index: int
    evidence: CorrEvidenceRef


@dataclass
class _EvalUnit:
    primary: CorrNormalizedEvent
    all_copies: list[CorrNormalizedEvent] = field(default_factory=list)


@dataclass
class CorrEngineStats:
    raw_events_count: int = 0
    evaluated_events_count: int = 0
    excluded_within_file_duplicates_count: int = 0
    collapsed_cross_file_copies_count: int = 0
    conflict_events_count: int = 0
    cross_file_conflict_events_count: int = 0
    missing_source_ip_events_count: int = 0
    missing_host_events_count: int = 0
    links_truncated: bool = False


def _clean_opt(val: str | None) -> str | None:
    if val is None:
        return None
    stripped = val.strip()
    return stripped if stripped else None


def _parse_valid_non_loopback_ip(raw_value: str | None) -> str | None:
    """Return canonical IP string iff strictly valid and not loopback or unspecified."""
    cleaned = _clean_opt(raw_value)
    if cleaned is None:
        return None
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if ip_obj.is_loopback or ip_obj.is_unspecified:
        return None
    return str(ip_obj)


def _is_loopback_ip(raw_value: str | None) -> bool:
    cleaned = _clean_opt(raw_value)
    if cleaned is None:
        return False
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _stable_id(prefix: str, parts: list[object]) -> str:
    payload = json.dumps(parts, ensure_ascii=False, separators=(",", ":"))
    return f"{prefix}-{hashlib.sha256(payload.encode('utf-8')).hexdigest()[:16]}"


def _sort_key(ev: CorrNormalizedEvent) -> tuple[datetime, str, str, int, str]:
    return (
        ev.timestamp_utc,
        ev.event_id,
        ev.evidence.original_filename,
        ev.record_index,
        ev.id,
    )


def _fmt_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def _is_login(ev: CorrNormalizedEvent) -> bool:
    return ev.event_category == "auth" and ev.event_type.strip().lower() in LOGIN_TYPES


def _is_logout(ev: CorrNormalizedEvent) -> bool:
    return ev.event_category == "auth" and ev.event_type.strip().lower() in LOGOUT_TYPES


def _is_file_access(ev: CorrNormalizedEvent) -> bool:
    return ev.event_type.strip().lower() == "file_access"


def _is_network(ev: CorrNormalizedEvent) -> bool:
    return ev.event_type.strip().lower() == "network_activity"


def _is_integrity_marker(ev: CorrNormalizedEvent) -> bool:
    return ev.event_type.strip().lower() == "integrity_check"


def _to_event_ref(unit: _EvalUnit) -> CorrelationEventRef:
    ev = unit.primary
    extras = unit.all_copies[1:]
    collapsed_files = (
        sorted({c.evidence.original_filename for c in unit.all_copies}) if extras else []
    )
    return CorrelationEventRef(
        id=ev.id,
        ingestion_run_id=ev.ingestion_run_id,
        run_is_superseded=ev.run_is_superseded,
        case_id=ev.case_id,
        external_case_id=ev.external_case_id,
        event_id=ev.event_id,
        timestamp_utc=ev.timestamp_utc,
        raw_timestamp=ev.raw_timestamp,
        host=ev.host,
        account=ev.account,
        source_ip=ev.source_ip,
        action=ev.action,
        outcome=ev.outcome,
        event_type=ev.event_type,
        event_category=ev.event_category,  # type: ignore[arg-type]
        resource=ev.resource,
        details=ev.details,
        record_origin=ev.record_origin,
        source_reference=ev.source_reference,
        duplicate_status=ev.duplicate_status,  # type: ignore[arg-type]
        duplicate_of_event_id=ev.duplicate_of_event_id,
        canonical_fingerprint=ev.canonical_fingerprint,
        conflict_details=ev.conflict_details,
        warnings=list(ev.warnings),
        created_at=ev.created_at,
        evidence_id=ev.evidence.evidence_id,
        original_filename=ev.evidence.original_filename,
        evidence_file_type=ev.evidence.file_type,
        evidence_storage_reference=ev.evidence.storage_reference,
        evidence_sha256=ev.evidence_sha256,
        current_recorded_sha256=ev.evidence.current_recorded_sha256,
        hash_matches_current_baseline=(
            ev.evidence_sha256 == ev.evidence.current_recorded_sha256
        ),
        evidence_integrity_status=ev.evidence.integrity_status,  # type: ignore[arg-type]
        evidence_last_verified_at=ev.evidence.last_verified_at,
        source_row_or_index=ev.source_row_or_index,
        record_index=ev.record_index,
        collapsed_copy_count=len(extras),
        collapsed_from_files=collapsed_files,
    )


def _to_raw_event_ref(ev: CorrNormalizedEvent) -> CorrelationEventRef:
    return _to_event_ref(_EvalUnit(primary=ev, all_copies=[ev]))


def _collect_sources(units: list[_EvalUnit]) -> list[CorrelationEvidenceSource]:
    source_map: dict[str, tuple[CorrEvidenceRef, set[str]]] = {}
    for unit in units:
        for copy_ev in unit.all_copies:
            entry = source_map.get(copy_ev.evidence.evidence_id)
            if entry is None:
                source_map[copy_ev.evidence.evidence_id] = (copy_ev.evidence, {copy_ev.id})
            else:
                entry[1].add(copy_ev.id)
    return [
        CorrelationEvidenceSource(
            evidence_id=ref.evidence_id,
            original_filename=ref.original_filename,
            file_type=ref.file_type,
            storage_reference=ref.storage_reference,
            integrity_status=ref.integrity_status,  # type: ignore[arg-type]
            last_verified_at=ref.last_verified_at,
            event_count=len(row_ids),
        )
        for ref, row_ids in sorted(
            source_map.values(), key=lambda pair: (pair[0].original_filename, pair[0].evidence_id)
        )
    ]


def _tuple_key(ev: CorrNormalizedEvent) -> tuple[str, str, str] | None:
    """Strict non-empty, non-loopback (account, host, source_ip) context tuple."""
    acct = _clean_opt(ev.account)
    host = _clean_opt(ev.host)
    ip = _parse_valid_non_loopback_ip(ev.source_ip)
    if acct is None or host is None or ip is None:
        return None
    return (acct, host, ip)


def _effective_confidence(
    base_tier: str,
    units: list[_EvalUnit],
    conflict_event_ids: set[str],
) -> tuple[str, list[str]]:
    """Downgrade link to contradictory_or_missing if it touches conflict or flagged evidence."""
    notes: list[str] = []
    tier = base_tier

    ev_ids = sorted({u.primary.event_id for u in units})
    conflict_hits = [eid for eid in ev_ids if eid in conflict_event_ids]
    flagged_files = sorted(
        {
            c.evidence.original_filename
            for u in units
            for c in u.all_copies
            if c.evidence.integrity_status in ("mismatch", "missing")
        }
    )
    unverified_files = sorted(
        {
            c.evidence.original_filename
            for u in units
            for c in u.all_copies
            if c.evidence.integrity_status == "unverified"
        }
    )
    if conflict_hits:
        tier = "contradictory_or_missing"
        notes.append(
            f"Touches conflicting event_id(s) {', '.join(conflict_hits)} (see CORR-DQ); "
            f"base attribute confidence was '{base_tier}'."
        )
    if flagged_files:
        tier = "contradictory_or_missing"
        notes.append(
            f"Originating evidence file(s) currently flagged mismatch/missing: {', '.join(flagged_files)}. "
            f"Base attribute confidence was '{base_tier}'."
        )
    if unverified_files:
        notes.append(
            f"Originating evidence file(s) currently have integrity status 'unverified': {', '.join(unverified_files)}."
        )
    collapsed_extra = sum(len(u.all_copies) - 1 for u in units)
    if collapsed_extra > 0:
        notes.append(
            f"Collapsed {collapsed_extra} identical cross-file duplicate copy/copies "
            "(matching event_id and canonical_fingerprint); all originating files remain linked."
        )
    return tier, notes


def run_correlation_engine(
    *,
    case_id: str,
    raw_events: list[CorrNormalizedEvent],
    detection_findings: list[DetectionFinding],
    thresholds: CorrelationThresholds,
) -> tuple[
    list[CorrelationLink],
    list[CandidateIncidentGroup],
    list[ContextualMarkerItem],
    list[CorrelationDetectionAnchor],
    CorrEngineStats,
]:
    """Compute typed correlations, bounded candidate groups, and isolated markers."""
    stats = CorrEngineStats(raw_events_count=len(raw_events))
    ordered = sorted(raw_events, key=_sort_key)

    for ev in ordered:
        if _clean_opt(ev.source_ip) is None:
            stats.missing_source_ip_events_count += 1
        if _clean_opt(ev.host) is None:
            stats.missing_host_events_count += 1

    # 1. Separate within-evidence duplicates, conflicts, and cross-file identical copies
    seen_by_eid: dict[str, list[CorrNormalizedEvent]] = defaultdict(list)
    conflict_rows_by_eid: dict[str, list[CorrNormalizedEvent]] = defaultdict(list)
    units_by_eid_fp: dict[tuple[str, str], _EvalUnit] = {}
    canonical_fp_by_eid: dict[str, str] = {}
    eval_units: list[_EvalUnit] = []
    within_file_dup_eids: set[str] = set()

    for ev in ordered:
        seen_by_eid[ev.event_id].append(ev)

        if ev.duplicate_status in ("exact_duplicate", "equivalent_duplicate"):
            stats.excluded_within_file_duplicates_count += 1
            within_file_dup_eids.add(ev.event_id)
            continue

        if ev.duplicate_status == "conflict":
            stats.conflict_events_count += 1
            conflict_rows_by_eid[ev.event_id].append(ev)
            continue

        existing_fp = canonical_fp_by_eid.get(ev.event_id)
        if existing_fp is None:
            unit = _EvalUnit(primary=ev, all_copies=[ev])
            canonical_fp_by_eid[ev.event_id] = ev.canonical_fingerprint
            units_by_eid_fp[(ev.event_id, ev.canonical_fingerprint)] = unit
            eval_units.append(unit)
        elif existing_fp == ev.canonical_fingerprint:
            units_by_eid_fp[(ev.event_id, existing_fp)].all_copies.append(ev)
            stats.collapsed_cross_file_copies_count += 1
        else:
            stats.cross_file_conflict_events_count += 1
            stats.conflict_events_count += 1
            conflict_rows_by_eid[ev.event_id].append(ev)

    for eid in list(conflict_rows_by_eid.keys()):
        conflict_rows_by_eid[eid] = sorted(
            [
                row
                for row in seen_by_eid[eid]
                if row.duplicate_status not in ("exact_duplicate", "equivalent_duplicate")
            ],
            key=_sort_key,
        )

    conflict_event_ids = set(conflict_rows_by_eid.keys())
    eval_units.sort(key=lambda u: _sort_key(u.primary))
    stats.evaluated_events_count = len(eval_units)

    # 2. Isolate integrity_check / collection markers (CORR-R7)
    contextual_markers: list[ContextualMarkerItem] = []
    operational_units: list[_EvalUnit] = []
    for u in eval_units:
        if _is_integrity_marker(u.primary):
            reason = (
                "Event type 'integrity_check' (dataset/system verification marker"
                + (
                    ", loopback source_ip"
                    if _is_loopback_ip(u.primary.source_ip)
                    else ""
                )
                + ") is isolated from behavioral correlation chains to prevent false links."
            )
            contextual_markers.append(
                ContextualMarkerItem(event=_to_event_ref(u), isolation_reason=reason)
            )
        else:
            operational_units.append(u)

    links: list[CorrelationLink] = []
    pair_rule_seen: set[tuple[str, str, str]] = set()
    unit_by_row_id: dict[str, _EvalUnit] = {u.primary.id: u for u in operational_units}

    def add_link(link: CorrelationLink, dedup_key: tuple[str, str, str] | None = None) -> None:
        if dedup_key is not None:
            if dedup_key in pair_rule_seen:
                return
            pair_rule_seen.add(dedup_key)
        if len(links) >= MAX_CORRELATION_LINKS:
            stats.links_truncated = True
            return
        links.append(link)

    findings_by_eid: dict[str, list[DetectionFinding]] = defaultdict(list)
    for fnd in detection_findings:
        for seid in fnd.supporting_event_ids:
            findings_by_eid[seid].append(fnd)

    def linked_finding_ids_for(units: list[_EvalUnit]) -> list[str]:
        found: set[str] = set()
        for u in units:
            for fnd in findings_by_eid.get(u.primary.event_id, ()):
                found.add(fnd.finding_id)
        return sorted(found)

    # ------------------------------------------------------------------
    # CORR-R1: Same-Resource Operational Sequence (file_access <-> file_access)
    # ------------------------------------------------------------------
    r1_window = timedelta(minutes=thresholds.resource_window_minutes)
    by_resource: dict[str, list[_EvalUnit]] = defaultdict(list)
    for u in operational_units:
        if _is_file_access(u.primary):
            res = _clean_opt(u.primary.resource)
            if res is not None:
                by_resource[res].append(u)

    for resource, res_units in sorted(by_resource.items()):
        for i in range(len(res_units)):
            for j in range(i + 1, len(res_units)):
                src_u, dst_u = res_units[i], res_units[j]
                delta_sec = int(
                    (dst_u.primary.timestamp_utc - src_u.primary.timestamp_utc).total_seconds()
                )
                src_key = _tuple_key(src_u.primary)
                dst_key = _tuple_key(dst_u.primary)
                same_full_ctx = src_key is not None and src_key == dst_key
                within_win = (
                    timedelta(0)
                    <= (dst_u.primary.timestamp_utc - src_u.primary.timestamp_utc)
                    <= r1_window
                )

                matched = [f"resource={resource}", f"time_delta={delta_sec}s"]
                unmatched: list[str] = ["missing_field=process_id", "missing_field=session_id"]

                src_acct = _clean_opt(src_u.primary.account)
                dst_acct = _clean_opt(dst_u.primary.account)
                if src_acct and src_acct == dst_acct:
                    matched.append(f"account={src_acct}")
                elif not src_acct or not dst_acct:
                    unmatched.append("missing_field=account")
                else:
                    unmatched.append(f"different_account={src_acct} vs {dst_acct}")

                src_host = _clean_opt(src_u.primary.host)
                dst_host = _clean_opt(dst_u.primary.host)
                if src_host and src_host == dst_host:
                    matched.append(f"host={src_host}")
                elif not src_host or not dst_host:
                    unmatched.append("missing_field=host")
                else:
                    unmatched.append(f"different_host={src_host} vs {dst_host}")

                src_ip = _parse_valid_non_loopback_ip(src_u.primary.source_ip)
                dst_ip = _parse_valid_non_loopback_ip(dst_u.primary.source_ip)
                if src_ip and src_ip == dst_ip:
                    matched.append(f"source_ip={src_ip}")
                elif not src_ip or not dst_ip:
                    unmatched.append("missing_or_loopback_source_ip")
                else:
                    unmatched.append(f"different_source_ip={src_ip} vs {dst_ip}")

                if not within_win:
                    unmatched.append(
                        f"outside_resource_window={delta_sec}s > {thresholds.resource_window_minutes * 60}s"
                    )

                base_tier = (
                    "directly_observed" if (same_full_ctx and within_win) else "weak_ambiguous"
                )
                tier, u_notes = _effective_confidence(base_tier, [src_u, dst_u], conflict_event_ids)
                if (
                    src_u.primary.event_id in within_file_dup_eids
                    or dst_u.primary.event_id in within_file_dup_eids
                ):
                    u_notes.append(
                        "Within-evidence duplicate copy/copies were excluded from link generation."
                    )

                add_link(
                    CorrelationLink(
                        correlation_id=_stable_id(
                            "corr", [case_id, "CORR-R1", src_u.primary.id, dst_u.primary.id]
                        ),
                        rule_id="CORR-R1",
                        relationship_type=(
                            "same_resource_sequence"
                            if base_tier == "directly_observed"
                            else "cross_context_resource_overlap"
                        ),
                        confidence_tier=tier,  # type: ignore[arg-type]
                        base_confidence_tier=base_tier,  # type: ignore[arg-type]
                        title=f"{src_u.primary.event_id} ({src_u.primary.action}) -> {dst_u.primary.event_id} ({dst_u.primary.action}) on {resource}",
                        time_delta_seconds=delta_sec,
                        matched_attributes=matched,
                        unmatched_or_missing_attributes=unmatched,
                        observed_facts=[
                            f"Both events reference exact resource '{resource}' ({_fmt_utc(src_u.primary.timestamp_utc)} -> {_fmt_utc(dst_u.primary.timestamp_utc)}, delta {delta_sec}s).",
                            f"{src_u.primary.event_id}: {src_u.primary.action} ({src_u.primary.outcome}); {dst_u.primary.event_id}: {dst_u.primary.action} ({dst_u.primary.outcome}).",
                        ],
                        analytical_interpretation=(
                            "Repeated operations on the same file resource under matching account, host, and IP inside the configured window warrant sequence review."
                            if base_tier == "directly_observed"
                            else "Same resource was touched across differing context attributes or outside the configured resource window; requires manual verification before grouping."
                        ),
                        caution_note=(
                            "No process_id or session_id exists in source logs. Attribute alignment does not prove both actions were executed by the same process or individual."
                        ),
                        source_event=_to_event_ref(src_u),
                        target_event=_to_event_ref(dst_u),
                        related_events=[],
                        linked_finding_ids=linked_finding_ids_for([src_u, dst_u]),
                        evidence_sources=_collect_sources([src_u, dst_u]),
                        uncertainty_notes=u_notes,
                    ),
                    dedup_key=("CORR-R1", src_u.primary.id, dst_u.primary.id),
                )

    # ------------------------------------------------------------------
    # Group operational units by strict non-loopback (account, host, source_ip)
    # ------------------------------------------------------------------
    by_tuple: dict[tuple[str, str, str], list[_EvalUnit]] = defaultdict(list)
    for u in operational_units:
        tk = _tuple_key(u.primary)
        if tk is not None:
            by_tuple[tk].append(u)

    r2_window = timedelta(minutes=thresholds.session_window_minutes)
    r3_window = timedelta(minutes=thresholds.failed_auth_window_minutes)
    r4_window = timedelta(minutes=thresholds.network_window_minutes)

    for (acct, host, ip), t_units in sorted(by_tuple.items()):
        # CORR-R2: Auth login success -> file_access / network_activity [-> logout]
        for idx, start_u in enumerate(t_units):
            if not (
                _is_login(start_u.primary) and start_u.primary.outcome.strip().lower() == "success"
            ):
                continue

            window_end_ts = start_u.primary.timestamp_utc + r2_window
            for end_u in t_units[idx + 1 :]:
                if end_u.primary.timestamp_utc > window_end_ts:
                    break
                if _is_login(end_u.primary) and end_u.primary.outcome.strip().lower() == "success":
                    break

                is_ops = _is_file_access(end_u.primary) or _is_network(end_u.primary)
                is_closing_logout = (
                    _is_logout(end_u.primary)
                    and end_u.primary.outcome.strip().lower() == "success"
                )
                if not (is_ops or is_closing_logout):
                    continue

                delta_sec = int(
                    (end_u.primary.timestamp_utc - start_u.primary.timestamp_utc).total_seconds()
                )
                tier, u_notes = _effective_confidence(
                    "possible_review", [start_u, end_u], conflict_event_ids
                )
                rel_type = (
                    "session_boundary_logout"
                    if is_closing_logout
                    else "post_login_activity_context"
                )

                add_link(
                    CorrelationLink(
                        correlation_id=_stable_id(
                            "corr", [case_id, "CORR-R2", start_u.primary.id, end_u.primary.id]
                        ),
                        rule_id="CORR-R2",
                        relationship_type=rel_type,
                        confidence_tier=tier,  # type: ignore[arg-type]
                        base_confidence_tier="possible_review",
                        title=f"{start_u.primary.event_id} (login success) -> {end_u.primary.event_id} ({end_u.primary.event_type})",
                        time_delta_seconds=delta_sec,
                        matched_attributes=[
                            f"account={acct}",
                            f"host={host}",
                            f"source_ip={ip}",
                            f"time_delta={delta_sec}s",
                        ],
                        unmatched_or_missing_attributes=[
                            "missing_field=session_id",
                            "missing_field=process_id",
                        ],
                        observed_facts=[
                            f"Successful login '{start_u.primary.event_id}' preceded '{end_u.primary.event_id}' ({end_u.primary.event_type}:{end_u.primary.action}, {end_u.primary.outcome}) by {delta_sec}s.",
                            f"Shared non-loopback context: account='{acct}', host='{host}', source_ip='{ip}'.",
                        ],
                        analytical_interpretation=(
                            "Event occurred after a successful authentication under matching account, host, and IP before any closing logout or window expiry."
                        ),
                        caution_note=(
                            "No session_id token is recorded in normalized events. Temporal and attribute alignment is a plausible association, not proof of the same authenticated session."
                        ),
                        source_event=_to_event_ref(start_u),
                        target_event=_to_event_ref(end_u),
                        related_events=[],
                        linked_finding_ids=linked_finding_ids_for([start_u, end_u]),
                        evidence_sources=_collect_sources([start_u, end_u]),
                        uncertainty_notes=u_notes,
                    ),
                    dedup_key=("CORR-R2", start_u.primary.id, end_u.primary.id),
                )
                if is_closing_logout:
                    break

        # CORR-R3: Failed login near operational event with NO intervening login success
        for idx, fail_u in enumerate(t_units):
            if not (
                _is_login(fail_u.primary) and fail_u.primary.outcome.strip().lower() == "failed"
            ):
                continue

            cutoff_ts = fail_u.primary.timestamp_utc + r3_window
            for next_u in t_units[idx + 1 :]:
                if next_u.primary.timestamp_utc > cutoff_ts:
                    break
                if (
                    _is_login(next_u.primary)
                    and next_u.primary.outcome.strip().lower() == "success"
                ):
                    break
                if not (_is_file_access(next_u.primary) or _is_network(next_u.primary)):
                    continue

                delta_sec = int(
                    (next_u.primary.timestamp_utc - fail_u.primary.timestamp_utc).total_seconds()
                )
                tier, u_notes = _effective_confidence(
                    "weak_ambiguous", [fail_u, next_u], conflict_event_ids
                )
                add_link(
                    CorrelationLink(
                        correlation_id=_stable_id(
                            "corr", [case_id, "CORR-R3", fail_u.primary.id, next_u.primary.id]
                        ),
                        rule_id="CORR-R3",
                        relationship_type="failed_auth_near_operational_event",
                        confidence_tier=tier,  # type: ignore[arg-type]
                        base_confidence_tier="weak_ambiguous",
                        title=f"{fail_u.primary.event_id} (login failed) near {next_u.primary.event_id} ({next_u.primary.event_type})",
                        time_delta_seconds=delta_sec,
                        matched_attributes=[
                            f"account={acct}",
                            f"host={host}",
                            f"source_ip={ip}",
                            f"time_delta={delta_sec}s",
                        ],
                        unmatched_or_missing_attributes=[
                            "no_intervening_successful_login",
                            "missing_field=session_id",
                            "missing_field=process_id",
                        ],
                        observed_facts=[
                            f"Failed login '{fail_u.primary.event_id}' preceded '{next_u.primary.event_id}' ({next_u.primary.event_type}:{next_u.primary.action}, {next_u.primary.outcome}) by {delta_sec}s with no intervening successful login recorded.",
                            f"Shared context: account='{acct}', host='{host}', source_ip='{ip}'.",
                        ],
                        analytical_interpretation=(
                            "Ambiguous proximity link requiring analyst inspection; may reflect a pre-existing session, missing/rejected login record, cached credentials, or unrelated activity."
                        ),
                        caution_note=(
                            "A failed authentication cannot initiate a session. Do not treat this link as proof of unauthorized access or merge it into a successful-login group."
                        ),
                        source_event=_to_event_ref(fail_u),
                        target_event=_to_event_ref(next_u),
                        related_events=[],
                        linked_finding_ids=linked_finding_ids_for([fail_u, next_u]),
                        evidence_sources=_collect_sources([fail_u, next_u]),
                        uncertainty_notes=u_notes,
                    ),
                    dedup_key=("CORR-R3", fail_u.primary.id, next_u.primary.id),
                )

        # CORR-R4: file_access -> network_activity proximity
        file_units = [u for u in t_units if _is_file_access(u.primary)]
        net_units = [u for u in t_units if _is_network(u.primary)]
        for f_u in file_units:
            for n_u in net_units:
                delta = n_u.primary.timestamp_utc - f_u.primary.timestamp_utc
                if delta < timedelta(0) or delta > r4_window:
                    continue
                delta_sec = int(delta.total_seconds())
                tier, u_notes = _effective_confidence(
                    "possible_review", [f_u, n_u], conflict_event_ids
                )
                add_link(
                    CorrelationLink(
                        correlation_id=_stable_id(
                            "corr", [case_id, "CORR-R4", f_u.primary.id, n_u.primary.id]
                        ),
                        rule_id="CORR-R4",
                        relationship_type="file_access_before_network_activity",
                        confidence_tier=tier,  # type: ignore[arg-type]
                        base_confidence_tier="possible_review",
                        title=f"{f_u.primary.event_id} ({f_u.primary.action} {f_u.primary.resource}) -> {n_u.primary.event_id} ({n_u.primary.outcome})",
                        time_delta_seconds=delta_sec,
                        matched_attributes=[
                            f"account={acct}",
                            f"host={host}",
                            f"source_ip={ip}",
                            f"time_delta={delta_sec}s",
                        ],
                        unmatched_or_missing_attributes=[
                            "missing_field=process_id",
                            "missing_field=bytes_transferred",
                            "missing_field=socket_handle",
                        ],
                        observed_facts=[
                            f"File event '{f_u.primary.event_id}' ({f_u.primary.action} '{f_u.primary.resource}', {f_u.primary.outcome}) preceded network event '{n_u.primary.event_id}' ({n_u.primary.action}, target '{n_u.primary.resource}', {n_u.primary.outcome}) by {delta_sec}s.",
                            f"Shared context: account='{acct}', host='{host}', source_ip='{ip}'.",
                        ],
                        analytical_interpretation=(
                            "Temporal proximity between file activity and outbound network activity under the same context may warrant analyst review alongside endpoint/firewall logs."
                        ),
                        caution_note=(
                            "No process_id, socket, or byte-transfer evidence exists. This link does NOT establish or prove data exfiltration."
                        ),
                        source_event=_to_event_ref(f_u),
                        target_event=_to_event_ref(n_u),
                        related_events=[],
                        linked_finding_ids=linked_finding_ids_for([f_u, n_u]),
                        evidence_sources=_collect_sources([f_u, n_u]),
                        uncertainty_notes=u_notes,
                    ),
                    dedup_key=("CORR-R4", f_u.primary.id, n_u.primary.id),
                )

    # ------------------------------------------------------------------
    # CORR-R6: Cross-event valid non-loopback IP reference (network_activity.resource -> source_ip)
    # ------------------------------------------------------------------
    r6_window = timedelta(minutes=thresholds.ip_reference_window_minutes)
    by_valid_source_ip: dict[str, list[_EvalUnit]] = defaultdict(list)
    for u in operational_units:
        sip = _parse_valid_non_loopback_ip(u.primary.source_ip)
        if sip is not None:
            by_valid_source_ip[sip].append(u)

    for net_u in operational_units:
        if not _is_network(net_u.primary):
            continue
        # Strictly accept valid non-loopback, non-unspecified IP addresses only
        target_ip = _parse_valid_non_loopback_ip(net_u.primary.resource)
        if target_ip is None:
            continue
        for other_u in by_valid_source_ip.get(target_ip, ()):
            if other_u.primary.id == net_u.primary.id:
                continue
            delta_sec = int(
                abs((other_u.primary.timestamp_utc - net_u.primary.timestamp_utc).total_seconds())
            )
            if delta_sec > int(r6_window.total_seconds()):
                continue
            src_u, dst_u = (
                (net_u, other_u)
                if _sort_key(net_u.primary) <= _sort_key(other_u.primary)
                else (other_u, net_u)
            )
            tier, u_notes = _effective_confidence(
                "weak_ambiguous", [src_u, dst_u], conflict_event_ids
            )
            add_link(
                CorrelationLink(
                    correlation_id=_stable_id(
                        "corr", [case_id, "CORR-R6", net_u.primary.id, other_u.primary.id]
                    ),
                    rule_id="CORR-R6",
                    relationship_type="network_ip_reference_match",
                    confidence_tier=tier,  # type: ignore[arg-type]
                    base_confidence_tier="weak_ambiguous",
                    title=f"Network IP {target_ip} in {net_u.primary.event_id} matches source_ip in {other_u.primary.event_id}",
                    time_delta_seconds=delta_sec,
                    matched_attributes=[
                        f"ip_match={target_ip}",
                        f"time_delta={delta_sec}s",
                    ],
                    unmatched_or_missing_attributes=[
                        "missing_field=packet_direction_or_session",
                        "missing_field=process_id",
                    ],
                    observed_facts=[
                        f"Network event '{net_u.primary.event_id}' lists valid non-loopback IP '{target_ip}' in resource, matching source_ip of '{other_u.primary.event_id}' ({delta_sec}s apart).",
                    ],
                    analytical_interpretation=(
                        "Cross-event IP overlap suggests checking whether both events involve the same host/service, NAT gateway, or unrelated IP reuse."
                    ),
                    caution_note=(
                        "IP matching does not establish bidirectional communication, command-and-control, or shared attribution."
                    ),
                    source_event=_to_event_ref(src_u),
                    target_event=_to_event_ref(dst_u),
                    related_events=[],
                    linked_finding_ids=linked_finding_ids_for([src_u, dst_u]),
                    evidence_sources=_collect_sources([src_u, dst_u]),
                    uncertainty_notes=u_notes,
                ),
                dedup_key=("CORR-R6", src_u.primary.id, dst_u.primary.id),
            )

    # ------------------------------------------------------------------
    # Build BOUNDED Candidate Incident Groups (ONLY directly_observed + possible_review,
    # identical (account, host, non-loopback source_ip), max span <= max_group_span_minutes)
    # ------------------------------------------------------------------
    max_span = timedelta(minutes=thresholds.max_group_span_minutes)
    groupable_links = [
        lnk
        for lnk in links
        if lnk.target_event is not None
        and lnk.confidence_tier in ("directly_observed", "possible_review")
        and lnk.rule_id in ("CORR-R1", "CORR-R2", "CORR-R4")
    ]
    groupable_links.sort(key=lambda l: (l.source_event.timestamp_utc, l.correlation_id))

    parent: dict[str, str] = {}
    comp_members: dict[str, set[str]] = {}
    comp_span: dict[str, tuple[datetime, datetime]] = {}
    comp_ctx: dict[str, tuple[str, str, str]] = {}

    def find_root(node: str) -> str:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def ensure_node(row_id: str) -> bool:
        unit = unit_by_row_id.get(row_id)
        if unit is None or unit.primary.event_id in conflict_event_ids:
            return False
        tk = _tuple_key(unit.primary)
        if tk is None:
            return False
        if row_id not in parent:
            parent[row_id] = row_id
            comp_members[row_id] = {row_id}
            comp_span[row_id] = (unit.primary.timestamp_utc, unit.primary.timestamp_utc)
            comp_ctx[row_id] = tk
        return True

    accepted_group_links: list[CorrelationLink] = []
    for lnk in groupable_links:
        src_id = lnk.source_event.id
        dst_id = lnk.target_event.id if lnk.target_event else ""
        if not (ensure_node(src_id) and ensure_node(dst_id)):
            continue
        r_a = find_root(src_id)
        r_b = find_root(dst_id)
        if comp_ctx[r_a] != comp_ctx[r_b]:
            continue
        new_min = min(comp_span[r_a][0], comp_span[r_b][0])
        new_max = max(comp_span[r_a][1], comp_span[r_b][1])
        if (new_max - new_min) > max_span:
            continue
        accepted_group_links.append(lnk)
        if r_a != r_b:
            keep, drop = (r_a, r_b) if r_a < r_b else (r_b, r_a)
            parent[drop] = keep
            comp_members[keep].update(comp_members.pop(drop))
            comp_span[keep] = (new_min, new_max)
            comp_ctx.pop(drop)

    candidate_groups: list[CandidateIncidentGroup] = []
    eid_to_group_ids: dict[str, set[str]] = defaultdict(set)

    for root in sorted(comp_members.keys()):
        member_ids = comp_members[root]
        if len(member_ids) < 2:
            continue
        grp_units = sorted(
            [unit_by_row_id[mid] for mid in member_ids], key=lambda u: _sort_key(u.primary)
        )
        grp_links = [
            lnk
            for lnk in accepted_group_links
            if lnk.source_event.id in member_ids
            and lnk.target_event
            and lnk.target_event.id in member_ids
        ]
        acct, host, ip = comp_ctx[root]
        first_ts, last_ts = comp_span[root]
        actual_span_sec = int((last_ts - first_ts).total_seconds())
        grp_eids = [u.primary.event_id for u in grp_units]
        grp_id = _stable_id("grp", [case_id, acct, host, ip, grp_eids])
        for eid in grp_eids:
            eid_to_group_ids[eid].add(grp_id)

        conf_breakdown = {
            tier_name: sum(1 for lnk in grp_links if lnk.confidence_tier == tier_name)
            for tier_name in ("directly_observed", "possible_review")
        }
        grp_sources = _collect_sources(grp_units)
        grp_findings = sorted(
            {
                fnd.finding_id
                for u in grp_units
                for fnd in findings_by_eid.get(u.primary.event_id, ())
            }
        )
        grp_notes = [
            "Candidate event group requires analyst review — not a confirmed security incident.",
            "No session_id or process_id exists in source logs; grouping relies on aligned attributes within a bounded UTC window.",
        ]
        if any(len(u.all_copies) > 1 for u in grp_units):
            grp_notes.append(
                "One or more events collapsed identical cross-file copies; all originating files remain linked."
            )
        flagged = [
            s.original_filename
            for s in grp_sources
            if s.integrity_status in ("mismatch", "missing")
        ]
        if flagged:
            grp_notes.append(
                f"Originating evidence file(s) currently flagged mismatch/missing: {', '.join(flagged)}."
            )

        candidate_groups.append(
            CandidateIncidentGroup(
                group_id=grp_id,
                title=f"Candidate group: {acct} @ {host} ({ip}) — {len(grp_units)} events",
                grouping_basis=(
                    f"Connected components of directly_observed and possible_review links only, "
                    f"requiring identical (account='{acct}', host='{host}', non-loopback source_ip='{ip}') "
                    f"and total span <= {thresholds.max_group_span_minutes} min (actual: {actual_span_sec}s). "
                    "Weak/ambiguous, conflicting, and integrity_check records never bridge groups."
                ),
                max_group_span_minutes=thresholds.max_group_span_minutes,
                actual_span_seconds=actual_span_sec,
                account=acct,
                host=host,
                source_ip=ip,
                first_seen_utc=first_ts,
                last_seen_utc=last_ts,
                event_count=len(grp_units),
                correlation_count=len(grp_links),
                confidence_breakdown=conf_breakdown,
                event_ids=grp_eids,
                events=[_to_event_ref(u) for u in grp_units],
                correlation_ids=[lnk.correlation_id for lnk in grp_links],
                linked_finding_ids=grp_findings,
                evidence_sources=grp_sources,
                uncertainty_notes=grp_notes,
            )
        )

    candidate_groups.sort(key=lambda g: (-g.last_seen_utc.timestamp(), g.group_id))

    # ------------------------------------------------------------------
    # CORR-R5: Read-only anchors to Module 6 auth findings
    # ------------------------------------------------------------------
    detection_anchors: list[CorrelationDetectionAnchor] = []
    for fnd in detection_findings:
        linked_grps = sorted(
            {
                gid
                for seid in fnd.supporting_event_ids
                for gid in eid_to_group_ids.get(seid, ())
            }
        )
        detection_anchors.append(
            CorrelationDetectionAnchor(
                finding_id=fnd.finding_id,
                rule_id=fnd.rule_id,
                rule_name=fnd.rule_name,
                severity=fnd.severity,
                finding_type=fnd.finding_type,
                title=fnd.title,
                supporting_event_ids=list(fnd.supporting_event_ids),
                linked_group_ids=linked_grps,
            )
        )

        matched_units = [
            u for u in operational_units if u.primary.event_id in set(fnd.supporting_event_ids)
        ]
        if matched_units:
            anchor_u = matched_units[0]
            tier, u_notes = _effective_confidence(
                "directly_observed", matched_units, conflict_event_ids
            )
            add_link(
                CorrelationLink(
                    correlation_id=_stable_id(
                        "corr",
                        [case_id, "CORR-R5", fnd.finding_id, [u.primary.id for u in matched_units]],
                    ),
                    rule_id="CORR-R5",
                    relationship_type="detection_finding_anchor",
                    confidence_tier=tier,  # type: ignore[arg-type]
                    base_confidence_tier="directly_observed",
                    title=f"Module 6 finding {fnd.rule_id} ({fnd.finding_id}) references {len(matched_units)} event(s)",
                    time_delta_seconds=None,
                    matched_attributes=[
                        f"finding_id={fnd.finding_id}",
                        f"rule_id={fnd.rule_id}",
                        f"shared_event_ids={','.join(u.primary.event_id for u in matched_units)}",
                    ],
                    unmatched_or_missing_attributes=[],
                    observed_facts=[
                        f"Module 6 rule '{fnd.rule_id}' ({fnd.severity}) explicitly cites event ID(s): {', '.join(u.primary.event_id for u in matched_units)}.",
                    ],
                    analytical_interpretation=(
                        "Exact membership anchor linking an authentication indicator from Module 6 into cross-category event context."
                    ),
                    caution_note=(
                        "Membership link confirms only that Module 6 cited these event IDs; the underlying Module 6 finding remains an indicator, not proof of compromise."
                    ),
                    source_event=_to_event_ref(anchor_u),
                    target_event=None,
                    related_events=[_to_event_ref(u) for u in matched_units],
                    linked_finding_ids=[fnd.finding_id],
                    evidence_sources=_collect_sources(matched_units),
                    uncertainty_notes=u_notes,
                ),
                dedup_key=("CORR-R5", fnd.finding_id, anchor_u.primary.id),
            )

    # ------------------------------------------------------------------
    # CORR-DQ: Conflicting Event Records (never merged, never bridge groups)
    # ------------------------------------------------------------------
    for eid, rows in sorted(conflict_rows_by_eid.items()):
        row_refs = [_to_raw_event_ref(r) for r in rows]
        src_units = [_EvalUnit(primary=r, all_copies=[r]) for r in rows]
        cross_file = len({r.evidence.evidence_id for r in rows}) > 1
        notes = [
            "Conflicting records are never automatically merged and never bridge candidate event groups.",
        ]
        if cross_file:
            notes.append(
                "Same event_id appeared across multiple evidence files with differing canonical_fingerprint values."
            )
        notes.extend(r.conflict_details for r in rows if r.conflict_details)

        add_link(
            CorrelationLink(
                correlation_id=_stable_id(
                    "corr", [case_id, "CORR-DQ", eid, [r.id for r in rows]]
                ),
                rule_id="CORR-DQ",
                relationship_type="conflicting_event_records",
                confidence_tier="contradictory_or_missing",
                base_confidence_tier="contradictory_or_missing",
                title=f"Conflicting records for event_id {eid} ({len(rows)} non-identical versions)",
                time_delta_seconds=None,
                matched_attributes=[f"event_id={eid}"],
                unmatched_or_missing_attributes=["canonical_fingerprint_mismatch"],
                observed_facts=[
                    f"Event ID '{eid}' has {len(rows)} contradictory record(s) with {len({r.canonical_fingerprint for r in rows})} distinct canonical fingerprint(s).",
                    f"Originating file(s): {', '.join(s.original_filename for s in _collect_sources(src_units))}.",
                ],
                analytical_interpretation=(
                    "Data-consistency contradiction requiring investigator review of the originating evidence artifacts."
                ),
                caution_note=(
                    "Do not assume either version is authoritative without checking evidence integrity and collection provenance."
                ),
                source_event=row_refs[0],
                target_event=row_refs[1] if len(row_refs) > 1 else None,
                related_events=row_refs,
                linked_finding_ids=sorted(f.finding_id for f in findings_by_eid.get(eid, ())),
                evidence_sources=_collect_sources(src_units),
                uncertainty_notes=notes,
            ),
            dedup_key=("CORR-DQ", eid, rows[0].id),
        )

    links.sort(
        key=lambda l: (
            -CONFIDENCE_RANK.get(l.confidence_tier, 0),
            -l.source_event.timestamp_utc.timestamp(),
            l.rule_id,
            l.correlation_id,
        )
    )
    return links, candidate_groups, contextual_markers, detection_anchors, stats
