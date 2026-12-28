"""Pure, deterministic, explainable Suspicious Activity Detection engine.

Performs zero database or filesystem I/O so it can be unit-tested independently
and reused cleanly by future investigation, correlation, or reporting modules.

Important principles:
- Findings are rule-based investigation indicators, NOT proof of malicious activity.
- Cross-file identical records are collapsed for threshold counting ONLY when both
  `event_id` and `canonical_fingerprint` match, while preserving references to every
  originating evidence file.
- Conflicting records (same `event_id`, differing `canonical_fingerprint`) are NEVER
  silently merged or allowed to inflate behavioral rule counts; they are surfaced
  explicitly as `DQ-R1` data-quality findings.
- Missing/blank IP addresses or host values are NEVER treated as matching values.
- No hardcoded "after-hours" rule is applied because business-hour policy and local
  organization timezone are not present in evidence records.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from app.schemas.detections import (
    DetectionEvidenceSource,
    DetectionFinding,
    DetectionThresholds,
    SupportingDetectionEvent,
)
from app.schemas.log_processing import ProcessingWarning

SEVERITY_RANK: dict[str, int] = {
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
}

LOGIN_EVENT_TYPES = frozenset({"login", "auth", "authentication", "session_auth"})

ALL_RULE_IDS: tuple[str, ...] = (
    "AUTH-R1",
    "AUTH-R2",
    "AUTH-R3",
    "AUTH-R4",
    "AUTH-R5",
    "AUTH-R6",
    "DQ-R1",
)


@dataclass(frozen=True)
class EngineEvidenceRef:
    """Read-only snapshot of an originating evidence artifact."""

    evidence_id: str
    original_filename: str
    file_type: str
    storage_reference: str
    integrity_status: str
    last_verified_at: datetime | None
    current_recorded_sha256: str


@dataclass(frozen=True)
class EngineAuthEvent:
    """Normalized authentication event input passed to the pure rule engine."""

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
    evidence: EngineEvidenceRef


@dataclass
class _EvalUnit:
    """Canonical authentication event used for deterministic threshold counting."""

    primary: EngineAuthEvent
    all_copies: list[EngineAuthEvent] = field(default_factory=list)


@dataclass
class EngineRunStats:
    """Counts describing deduplication, conflict separation, and missing fields."""

    raw_auth_events_count: int = 0
    evaluated_auth_events_count: int = 0
    excluded_within_file_duplicates_count: int = 0
    collapsed_cross_file_copies_count: int = 0
    conflict_auth_events_count: int = 0
    cross_file_conflict_events_count: int = 0
    missing_source_ip_events_count: int = 0
    missing_host_events_count: int = 0


def _stable_finding_id(
    case_id: str,
    rule_id: str,
    group_key: str,
    supporting_event_ids: list[str],
) -> str:
    payload = json.dumps(
        [case_id, rule_id, group_key, sorted(set(supporting_event_ids))],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    return f"fnd-{digest}"


def _clean_optional(val: str | None) -> str | None:
    if val is None:
        return None
    stripped = val.strip()
    return stripped if stripped else None


def _is_login_event(ev: EngineAuthEvent) -> bool:
    return ev.event_type.strip().lower() in LOGIN_EVENT_TYPES


def _format_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def _sort_key(ev: EngineAuthEvent) -> tuple[datetime, str, str, int, str]:
    return (
        ev.timestamp_utc,
        ev.event_id,
        ev.evidence.original_filename,
        ev.record_index,
        ev.id,
    )


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Deterministically merge overlapping index windows [start, end] (inclusive)."""
    if not intervals:
        return []
    ordered = sorted(intervals, key=lambda pair: (pair[0], pair[1]))
    merged: list[tuple[int, int]] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def _build_supporting_and_sources(
    units: list[_EvalUnit],
    *,
    raw_events_mode: list[EngineAuthEvent] | None = None,
) -> tuple[list[SupportingDetectionEvent], list[DetectionEvidenceSource], int]:
    """Serialize supporting events and deduplicated originating evidence sources."""
    supporting: list[SupportingDetectionEvent] = []
    source_map: dict[str, tuple[EngineEvidenceRef, set[str]]] = {}
    collapsed_total = 0

    if raw_events_mode is not None:
        for ev in sorted(raw_events_mode, key=_sort_key):
            supporting.append(
                SupportingDetectionEvent(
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
                    collapsed_copy_count=0,
                    collapsed_from_files=[],
                )
            )
            entry = source_map.get(ev.evidence.evidence_id)
            if entry is None:
                source_map[ev.evidence.evidence_id] = (ev.evidence, {ev.id})
            else:
                entry[1].add(ev.id)
    else:
        for unit in sorted(units, key=lambda u: _sort_key(u.primary)):
            ev = unit.primary
            extra_copies = unit.all_copies[1:]
            collapsed_total += len(extra_copies)
            collapsed_files = sorted(
                {c.evidence.original_filename for c in unit.all_copies}
            ) if extra_copies else []
            supporting.append(
                SupportingDetectionEvent(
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
                    collapsed_copy_count=len(extra_copies),
                    collapsed_from_files=collapsed_files,
                )
            )
            # Preserve references to EVERY originating evidence file across collapsed copies
            for copy_ev in unit.all_copies:
                entry = source_map.get(copy_ev.evidence.evidence_id)
                if entry is None:
                    source_map[copy_ev.evidence.evidence_id] = (copy_ev.evidence, {copy_ev.id})
                else:
                    entry[1].add(copy_ev.id)

    sources = [
        DetectionEvidenceSource(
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
    return supporting, sources, collapsed_total


def _collect_common_uncertainty_notes(
    units: list[_EvalUnit],
    *,
    sources: list[DetectionEvidenceSource],
    within_file_dup_event_ids: set[str],
    conflict_event_ids: set[str],
    conflict_accounts: set[str],
    collapsed_cross_file_copies: int,
    missing_ip_count: int = 0,
    missing_host_count: int = 0,
) -> list[str]:
    notes: list[str] = []
    if collapsed_cross_file_copies > 0:
        notes.append(
            f"Collapsed {collapsed_cross_file_copies} identical cross-file duplicate copy/copies "
            "(matching event_id and canonical_fingerprint) for counting; all originating files remain linked."
        )
    referenced_eids = {u.primary.event_id for u in units}
    dup_hits = sorted(referenced_eids & within_file_dup_event_ids)
    if dup_hits:
        notes.append(
            f"Within-evidence duplicate copy/copies for event_id(s) {', '.join(dup_hits)} "
            "were excluded from threshold counting."
        )
    conflict_hits = sorted(referenced_eids & conflict_event_ids)
    if conflict_hits:
        notes.append(
            f"Conflicting record(s) exist for event_id(s) {', '.join(conflict_hits)} and were "
            "excluded from behavioral counts; review finding DQ-R1."
        )
    else:
        accounts = {u.primary.account for u in units if u.primary.account}
        acct_conflict = sorted(accounts & conflict_accounts)
        if acct_conflict:
            notes.append(
                f"Other conflicting authentication records exist in this case for account(s) "
                f"{', '.join(acct_conflict)}; review finding DQ-R1."
            )
    if missing_ip_count > 0:
        notes.append(
            f"{missing_ip_count} supporting event(s) had no recorded source_ip; missing IPs are never treated as matching."
        )
    if missing_host_count > 0:
        notes.append(
            f"{missing_host_count} supporting event(s) had no recorded host; missing hosts are never treated as matching."
        )
    flagged = [s.original_filename for s in sources if s.integrity_status in ("mismatch", "missing")]
    if flagged:
        notes.append(
            f"Originating evidence file(s) currently flagged mismatch/missing: {', '.join(flagged)}. "
            "Do not treat derived indicators as verified until integrity is reviewed."
        )
    unverified = [s.original_filename for s in sources if s.integrity_status == "unverified"]
    if unverified:
        notes.append(
            f"Originating evidence file(s) currently have integrity status 'unverified': {', '.join(unverified)}."
        )
    return notes


def run_detection_engine(
    *,
    case_id: str,
    raw_events: list[EngineAuthEvent],
    thresholds: DetectionThresholds,
) -> tuple[list[DetectionFinding], EngineRunStats]:
    """Evaluate all 7 deterministic rules over case-scoped normalized auth events."""
    stats = EngineRunStats(raw_auth_events_count=len(raw_events))
    ordered = sorted(raw_events, key=_sort_key)

    for ev in ordered:
        if _clean_optional(ev.source_ip) is None:
            stats.missing_source_ip_events_count += 1
        if _clean_optional(ev.host) is None:
            stats.missing_host_events_count += 1

    within_file_dup_event_ids: set[str] = set()
    conflict_rows_by_eid: dict[str, list[EngineAuthEvent]] = defaultdict(list)
    seen_event_ids_by_eid: dict[str, list[EngineAuthEvent]] = defaultdict(list)

    # First pass: separate within-evidence duplicates & conflicts from canonical evaluation units
    units_by_eid_fp: dict[tuple[str, str], _EvalUnit] = {}
    canonical_fp_by_eid: dict[str, str] = {}
    eval_units: list[_EvalUnit] = []

    for ev in ordered:
        seen_event_ids_by_eid[ev.event_id].append(ev)

        if ev.duplicate_status in ("exact_duplicate", "equivalent_duplicate"):
            stats.excluded_within_file_duplicates_count += 1
            within_file_dup_event_ids.add(ev.event_id)
            continue

        if ev.duplicate_status == "conflict":
            stats.conflict_auth_events_count += 1
            conflict_rows_by_eid[ev.event_id].append(ev)
            continue

        # Unique record within its own evidence file — check cross-file identity
        existing_fp = canonical_fp_by_eid.get(ev.event_id)
        if existing_fp is None:
            unit = _EvalUnit(primary=ev, all_copies=[ev])
            canonical_fp_by_eid[ev.event_id] = ev.canonical_fingerprint
            units_by_eid_fp[(ev.event_id, ev.canonical_fingerprint)] = unit
            eval_units.append(unit)
        elif existing_fp == ev.canonical_fingerprint:
            # Exact cross-file identical copy: collapse for counting, retain provenance!
            units_by_eid_fp[(ev.event_id, existing_fp)].all_copies.append(ev)
            stats.collapsed_cross_file_copies_count += 1
        else:
            # Same event_id across separate files with differing canonical_fingerprint -> cross-file conflict!
            stats.cross_file_conflict_events_count += 1
            stats.conflict_auth_events_count += 1
            conflict_rows_by_eid[ev.event_id].append(ev)

    # Attach baseline / identical rows to conflict_rows_by_eid so DQ-R1 displays full contradiction
    for eid in list(conflict_rows_by_eid.keys()):
        conflict_rows_by_eid[eid] = sorted(
            [
                row
                for row in seen_event_ids_by_eid[eid]
                if row.duplicate_status not in ("exact_duplicate", "equivalent_duplicate")
            ],
            key=_sort_key,
        )

    eval_units.sort(key=lambda u: _sort_key(u.primary))
    stats.evaluated_auth_events_count = len(eval_units)

    conflict_event_ids = set(conflict_rows_by_eid.keys())
    conflict_accounts = {
        row.account
        for rows in conflict_rows_by_eid.values()
        for row in rows
        if _clean_optional(row.account) is not None
    }

    findings: list[DetectionFinding] = []

    # ------------------------------------------------------------------
    # Group units by account (only non-empty accounts)
    # ------------------------------------------------------------------
    by_account: dict[str, list[_EvalUnit]] = defaultdict(list)
    for u in eval_units:
        acct = _clean_optional(u.primary.account)
        if acct is not None:
            by_account[acct].append(u)

    # ------------------------------------------------------------------
    # AUTH-R1: Repeated Failed Login Attempts (per account, sliding window)
    # ------------------------------------------------------------------
    r1_window = timedelta(minutes=thresholds.failed_login_window_minutes)
    for account, acct_units in sorted(by_account.items()):
        failed_logins = [
            u
            for u in acct_units
            if _is_login_event(u.primary) and u.primary.outcome.strip().lower() == "failed"
        ]
        if len(failed_logins) < thresholds.failed_login_threshold:
            continue

        windows: list[tuple[int, int]] = []
        j = 0
        for i in range(len(failed_logins)):
            while (
                j + 1 < len(failed_logins)
                and (failed_logins[j + 1].primary.timestamp_utc - failed_logins[i].primary.timestamp_utc)
                <= r1_window
            ):
                j += 1
            if (j - i + 1) >= thresholds.failed_login_threshold:
                windows.append((i, j))

        for start_i, end_i in _merge_intervals(windows):
            cluster = failed_logins[start_i : end_i + 1]
            supporting, sources, collapsed_cnt = _build_supporting_and_sources(cluster)
            ips = sorted({ip for u in cluster if (ip := _clean_optional(u.primary.source_ip))})
            hosts = sorted({h for u in cluster if (h := _clean_optional(u.primary.host))})
            missing_ips = sum(1 for u in cluster if _clean_optional(u.primary.source_ip) is None)
            missing_hosts = sum(1 for u in cluster if _clean_optional(u.primary.host) is None)
            first_ts = cluster[0].primary.timestamp_utc
            last_ts = cluster[-1].primary.timestamp_utc
            span_sec = int((last_ts - first_ts).total_seconds())
            severity = "high" if len(cluster) >= 5 else "medium"
            eids = [u.primary.event_id for u in cluster]
            notes = _collect_common_uncertainty_notes(
                cluster,
                sources=sources,
                within_file_dup_event_ids=within_file_dup_event_ids,
                conflict_event_ids=conflict_event_ids,
                conflict_accounts=conflict_accounts,
                collapsed_cross_file_copies=collapsed_cnt,
                missing_ip_count=missing_ips,
                missing_host_count=missing_hosts,
            )

            findings.append(
                DetectionFinding(
                    finding_id=_stable_finding_id(case_id, "AUTH-R1", account, eids),
                    rule_id="AUTH-R1",
                    rule_name="Repeated Failed Login Attempts",
                    rule_description=(
                        "Flags clusters of repeated failed login events for the same account "
                        "inside a bounded UTC time window."
                    ),
                    finding_type="behavioral_indicator",
                    severity=severity,  # type: ignore[arg-type]
                    title=f"{len(cluster)} failed login attempts for account {account}",
                    observed_facts=[
                        f"Account '{account}' recorded {len(cluster)} distinct failed login event(s) within {span_sec}s ({_format_utc(first_ts)} to {_format_utc(last_ts)}).",
                        f"Observed source IP(s): {', '.join(ips) if ips else 'None recorded'}.",
                        f"Observed host(s): {', '.join(hosts) if hosts else 'None recorded'}.",
                        f"Supporting event IDs: {', '.join(eids)}.",
                    ],
                    analytical_interpretation=(
                        "Repeated authentication failures in a short window can warrant review for "
                        "password guessing, brute-force attempts, or a locked/misconfigured client. "
                        "This pattern alone does not confirm malicious activity."
                    ),
                    threshold_applied=(
                        f">= {thresholds.failed_login_threshold} distinct failed login(s) "
                        f"within {thresholds.failed_login_window_minutes} min (high severity at >= 5)."
                    ),
                    account=account,
                    accounts=[account],
                    source_ip=ips[0] if len(ips) == 1 else None,
                    source_ips=ips,
                    hosts=hosts,
                    first_seen_utc=first_ts,
                    last_seen_utc=last_ts,
                    event_count=len(cluster),
                    excluded_duplicate_count=collapsed_cnt,
                    supporting_event_ids=eids,
                    supporting_events=supporting,
                    evidence_sources=sources,
                    uncertainty_notes=notes,
                )
            )

    # ------------------------------------------------------------------
    # AUTH-R2: Failed Attempts Followed by Successful Login
    # ------------------------------------------------------------------
    r2_window = timedelta(minutes=thresholds.fail_then_success_window_minutes)
    for account, acct_units in sorted(by_account.items()):
        login_units = [u for u in acct_units if _is_login_event(u.primary)]
        consumed_fail_ids: set[str] = set()
        for idx, u in enumerate(login_units):
            if u.primary.outcome.strip().lower() != "success":
                continue
            success_ts = u.primary.timestamp_utc
            prior_fails = [
                f
                for f in login_units[:idx]
                if f.primary.outcome.strip().lower() == "failed"
                and f.primary.id not in consumed_fail_ids
                and timedelta(0) <= (success_ts - f.primary.timestamp_utc) <= r2_window
            ]
            if len(prior_fails) < thresholds.fail_then_success_min_failures:
                continue

            # Consume matched failures so later unrelated successes do not re-trigger on the same failures
            for f in prior_fails:
                consumed_fail_ids.add(f.primary.id)

            cluster = prior_fails + [u]
            supporting, sources, collapsed_cnt = _build_supporting_and_sources(cluster)
            succ_ip = _clean_optional(u.primary.source_ip)
            succ_host = _clean_optional(u.primary.host)
            fail_ips = sorted({ip for f in prior_fails if (ip := _clean_optional(f.primary.source_ip))})
            fail_hosts = sorted({h for f in prior_fails if (h := _clean_optional(f.primary.host))})
            all_ips = sorted({ip for c in cluster if (ip := _clean_optional(c.primary.source_ip))})
            all_hosts = sorted({h for c in cluster if (h := _clean_optional(c.primary.host))})
            missing_ips = sum(1 for c in cluster if _clean_optional(c.primary.source_ip) is None)
            missing_hosts = sum(1 for c in cluster if _clean_optional(c.primary.host) is None)

            # Strict non-missing match rule: missing IP or host NEVER counts as matching
            any_ip_match = bool(succ_ip and any(_clean_optional(f.primary.source_ip) == succ_ip for f in prior_fails))
            any_host_match = bool(succ_host and any(_clean_optional(f.primary.host) == succ_host for f in prior_fails))
            severity = "high" if (any_ip_match and any_host_match) else "medium"

            first_ts = cluster[0].primary.timestamp_utc
            last_ts = u.primary.timestamp_utc
            span_sec = int((last_ts - first_ts).total_seconds())
            eids = [c.primary.event_id for c in cluster]

            notes = _collect_common_uncertainty_notes(
                cluster,
                sources=sources,
                within_file_dup_event_ids=within_file_dup_event_ids,
                conflict_event_ids=conflict_event_ids,
                conflict_accounts=conflict_accounts,
                collapsed_cross_file_copies=collapsed_cnt,
                missing_ip_count=missing_ips,
                missing_host_count=missing_hosts,
            )
            if not any_ip_match:
                notes.append(
                    "Successful login source_ip did not match a non-null source_ip from the preceding failures "
                    "(differing or missing IP); severity adjusted to 'medium'."
                )
            elif not any_host_match:
                notes.append(
                    "Successful login host did not match a non-empty host from the preceding failures "
                    "(differing or missing host); severity adjusted to 'medium'."
                )

            findings.append(
                DetectionFinding(
                    finding_id=_stable_finding_id(case_id, "AUTH-R2", f"{account}:{u.primary.event_id}", eids),
                    rule_id="AUTH-R2",
                    rule_name="Failed Attempts Followed by Successful Login",
                    rule_description=(
                        "Flags multiple failed login attempts for an account followed chronologically "
                        "by a successful login within the configured UTC window."
                    ),
                    finding_type="behavioral_indicator",
                    severity=severity,  # type: ignore[arg-type]
                    title=f"{len(prior_fails)} failed login(s) followed by success for {account}",
                    observed_facts=[
                        f"Account '{account}' experienced {len(prior_fails)} distinct failed login(s) followed by successful login '{u.primary.event_id}' within {span_sec}s ({_format_utc(first_ts)} to {_format_utc(last_ts)}).",
                        f"Failure IP(s): {', '.join(fail_ips) if fail_ips else 'None recorded'} -> Success IP: {succ_ip or 'Not recorded'}.",
                        f"Failure host(s): {', '.join(fail_hosts) if fail_hosts else 'None recorded'} -> Success host: {succ_host or 'Not recorded'}.",
                        f"Supporting event IDs: {', '.join(eids)}.",
                    ],
                    analytical_interpretation=(
                        "Multiple consecutive failures preceding a successful login may indicate "
                        "credential guessing or unauthorized access, or legitimate repeated mistyped "
                        "credentials by the authorized user. Verify session activity and origin context."
                    ),
                    threshold_applied=(
                        f">= {thresholds.fail_then_success_min_failures} failed login(s) followed by "
                        f"success within {thresholds.fail_then_success_window_minutes} min "
                        "(high when both non-null source_ip and host match)."
                    ),
                    account=account,
                    accounts=[account],
                    source_ip=all_ips[0] if len(all_ips) == 1 else None,
                    source_ips=all_ips,
                    hosts=all_hosts,
                    first_seen_utc=first_ts,
                    last_seen_utc=last_ts,
                    event_count=len(cluster),
                    excluded_duplicate_count=collapsed_cnt,
                    supporting_event_ids=eids,
                    supporting_events=supporting,
                    evidence_sources=sources,
                    uncertainty_notes=notes,
                )
            )

    # ------------------------------------------------------------------
    # AUTH-R3: High-Frequency Login Burst (any outcome, per account)
    # ------------------------------------------------------------------
    r3_window = timedelta(minutes=thresholds.burst_window_minutes)
    for account, acct_units in sorted(by_account.items()):
        login_units = [u for u in acct_units if _is_login_event(u.primary)]
        if len(login_units) < thresholds.burst_threshold:
            continue

        windows = []
        j = 0
        for i in range(len(login_units)):
            while (
                j + 1 < len(login_units)
                and (login_units[j + 1].primary.timestamp_utc - login_units[i].primary.timestamp_utc)
                <= r3_window
            ):
                j += 1
            if (j - i + 1) >= thresholds.burst_threshold:
                windows.append((i, j))

        for start_i, end_i in _merge_intervals(windows):
            cluster = login_units[start_i : end_i + 1]
            supporting, sources, collapsed_cnt = _build_supporting_and_sources(cluster)
            ips = sorted({ip for u in cluster if (ip := _clean_optional(u.primary.source_ip))})
            hosts = sorted({h for u in cluster if (h := _clean_optional(u.primary.host))})
            missing_ips = sum(1 for u in cluster if _clean_optional(u.primary.source_ip) is None)
            missing_hosts = sum(1 for u in cluster if _clean_optional(u.primary.host) is None)
            first_ts = cluster[0].primary.timestamp_utc
            last_ts = cluster[-1].primary.timestamp_utc
            span_sec = int((last_ts - first_ts).total_seconds())
            severity = "high" if len(cluster) >= 10 else "medium"
            eids = [u.primary.event_id for u in cluster]
            notes = _collect_common_uncertainty_notes(
                cluster,
                sources=sources,
                within_file_dup_event_ids=within_file_dup_event_ids,
                conflict_event_ids=conflict_event_ids,
                conflict_accounts=conflict_accounts,
                collapsed_cross_file_copies=collapsed_cnt,
                missing_ip_count=missing_ips,
                missing_host_count=missing_hosts,
            )

            findings.append(
                DetectionFinding(
                    finding_id=_stable_finding_id(case_id, "AUTH-R3", account, eids),
                    rule_id="AUTH-R3",
                    rule_name="High-Frequency Login Burst",
                    rule_description=(
                        "Flags an elevated count of distinct login events (any outcome) for the "
                        "same account within a short UTC window."
                    ),
                    finding_type="behavioral_indicator",
                    severity=severity,  # type: ignore[arg-type]
                    title=f"Login burst ({len(cluster)} events) for account {account}",
                    observed_facts=[
                        f"Account '{account}' generated {len(cluster)} distinct login event(s) within {span_sec}s ({_format_utc(first_ts)} to {_format_utc(last_ts)}).",
                        f"Observed source IP(s): {', '.join(ips) if ips else 'None recorded'}.",
                        f"Observed host(s): {', '.join(hosts) if hosts else 'None recorded'}.",
                        f"Supporting event IDs: {', '.join(eids)}.",
                    ],
                    analytical_interpretation=(
                        "Elevated authentication frequency can reflect automated credential testing, "
                        "scripting activity, or reconnect loops after network instability."
                    ),
                    threshold_applied=(
                        f">= {thresholds.burst_threshold} distinct login event(s) within "
                        f"{thresholds.burst_window_minutes} min (high severity at >= 10)."
                    ),
                    account=account,
                    accounts=[account],
                    source_ip=ips[0] if len(ips) == 1 else None,
                    source_ips=ips,
                    hosts=hosts,
                    first_seen_utc=first_ts,
                    last_seen_utc=last_ts,
                    event_count=len(cluster),
                    excluded_duplicate_count=collapsed_cnt,
                    supporting_event_ids=eids,
                    supporting_events=supporting,
                    evidence_sources=sources,
                    uncertainty_notes=notes,
                )
            )

    # ------------------------------------------------------------------
    # AUTH-R4: Account Authentication Across Multiple Source IPs
    # ------------------------------------------------------------------
    r4_window = timedelta(minutes=thresholds.multi_ip_window_minutes)
    for account, acct_units in sorted(by_account.items()):
        ip_units = [u for u in acct_units if _clean_optional(u.primary.source_ip) is not None]
        missing_for_acct = len(acct_units) - len(ip_units)
        distinct_all_ips = {_clean_optional(u.primary.source_ip) for u in ip_units}
        if len(distinct_all_ips) < thresholds.multi_ip_threshold:
            continue

        windows = []
        j = 0
        for i in range(len(ip_units)):
            while (
                j + 1 < len(ip_units)
                and (ip_units[j + 1].primary.timestamp_utc - ip_units[i].primary.timestamp_utc)
                <= r4_window
            ):
                j += 1
            win_ips = {_clean_optional(u.primary.source_ip) for u in ip_units[i : j + 1]}
            if len(win_ips) >= thresholds.multi_ip_threshold:
                windows.append((i, j))

        for start_i, end_i in _merge_intervals(windows):
            cluster = ip_units[start_i : end_i + 1]
            supporting, sources, collapsed_cnt = _build_supporting_and_sources(cluster)
            ips = sorted({ip for u in cluster if (ip := _clean_optional(u.primary.source_ip))})
            hosts = sorted({h for u in cluster if (h := _clean_optional(u.primary.host))})
            first_ts = cluster[0].primary.timestamp_utc
            last_ts = cluster[-1].primary.timestamp_utc
            severity = "medium" if len(ips) >= 3 else "low"
            eids = [u.primary.event_id for u in cluster]
            notes = _collect_common_uncertainty_notes(
                cluster,
                sources=sources,
                within_file_dup_event_ids=within_file_dup_event_ids,
                conflict_event_ids=conflict_event_ids,
                conflict_accounts=conflict_accounts,
                collapsed_cross_file_copies=collapsed_cnt,
            )
            if missing_for_acct > 0:
                notes.append(
                    f"{missing_for_acct} other auth event(s) for account '{account}' lacked a source_ip "
                    "and were excluded from distinct IP counting."
                )

            findings.append(
                DetectionFinding(
                    finding_id=_stable_finding_id(case_id, "AUTH-R4", account, eids),
                    rule_id="AUTH-R4",
                    rule_name="Account Authentication Across Multiple Source IPs",
                    rule_description=(
                        "Flags an account authenticating from multiple distinct non-null source IP "
                        "addresses inside the configured UTC window."
                    ),
                    finding_type="behavioral_indicator",
                    severity=severity,  # type: ignore[arg-type]
                    title=f"Account {account} observed across {len(ips)} source IP addresses",
                    observed_facts=[
                        f"Account '{account}' appeared with {len(ips)} distinct non-null source IP(s) ({', '.join(ips)}) between {_format_utc(first_ts)} and {_format_utc(last_ts)}.",
                        f"Observed host(s): {', '.join(hosts) if hosts else 'None recorded'}.",
                        f"Supporting event IDs: {', '.join(eids)}.",
                    ],
                    analytical_interpretation=(
                        "Authentication from multiple IPs can indicate credential sharing, remote "
                        "unauthorized access, or benign VPN, DHCP reassignment, or roaming behavior."
                    ),
                    threshold_applied=(
                        f">= {thresholds.multi_ip_threshold} distinct non-null source IP(s) within "
                        f"{thresholds.multi_ip_window_minutes} min (medium severity at >= 3)."
                    ),
                    account=account,
                    accounts=[account],
                    source_ip=None,
                    source_ips=ips,
                    hosts=hosts,
                    first_seen_utc=first_ts,
                    last_seen_utc=last_ts,
                    event_count=len(cluster),
                    excluded_duplicate_count=collapsed_cnt,
                    supporting_event_ids=eids,
                    supporting_events=supporting,
                    evidence_sources=sources,
                    uncertainty_notes=notes,
                )
            )

    # ------------------------------------------------------------------
    # AUTH-R5: Account Authentication Across Multiple Hosts
    # ------------------------------------------------------------------
    r5_window = timedelta(minutes=thresholds.multi_host_window_minutes)
    for account, acct_units in sorted(by_account.items()):
        host_units = [u for u in acct_units if _clean_optional(u.primary.host) is not None]
        missing_host_for_acct = len(acct_units) - len(host_units)
        distinct_all_hosts = {_clean_optional(u.primary.host) for u in host_units}
        if len(distinct_all_hosts) < thresholds.multi_host_threshold:
            continue

        windows = []
        j = 0
        for i in range(len(host_units)):
            while (
                j + 1 < len(host_units)
                and (host_units[j + 1].primary.timestamp_utc - host_units[i].primary.timestamp_utc)
                <= r5_window
            ):
                j += 1
            win_hosts = {_clean_optional(u.primary.host) for u in host_units[i : j + 1]}
            if len(win_hosts) >= thresholds.multi_host_threshold:
                windows.append((i, j))

        for start_i, end_i in _merge_intervals(windows):
            cluster = host_units[start_i : end_i + 1]
            supporting, sources, collapsed_cnt = _build_supporting_and_sources(cluster)
            ips = sorted({ip for u in cluster if (ip := _clean_optional(u.primary.source_ip))})
            hosts = sorted({h for u in cluster if (h := _clean_optional(u.primary.host))})
            missing_ips = sum(1 for u in cluster if _clean_optional(u.primary.source_ip) is None)
            first_ts = cluster[0].primary.timestamp_utc
            last_ts = cluster[-1].primary.timestamp_utc
            severity = "medium" if len(hosts) >= 3 else "low"
            eids = [u.primary.event_id for u in cluster]
            notes = _collect_common_uncertainty_notes(
                cluster,
                sources=sources,
                within_file_dup_event_ids=within_file_dup_event_ids,
                conflict_event_ids=conflict_event_ids,
                conflict_accounts=conflict_accounts,
                collapsed_cross_file_copies=collapsed_cnt,
                missing_ip_count=missing_ips,
            )
            if missing_host_for_acct > 0:
                notes.append(
                    f"{missing_host_for_acct} other auth event(s) for account '{account}' lacked a host value "
                    "and were excluded from distinct host counting."
                )

            findings.append(
                DetectionFinding(
                    finding_id=_stable_finding_id(case_id, "AUTH-R5", account, eids),
                    rule_id="AUTH-R5",
                    rule_name="Account Authentication Across Multiple Hosts",
                    rule_description=(
                        "Flags an account authenticating across multiple distinct non-empty hosts "
                        "inside the configured UTC window."
                    ),
                    finding_type="behavioral_indicator",
                    severity=severity,  # type: ignore[arg-type]
                    title=f"Account {account} authenticated across {len(hosts)} hosts",
                    observed_facts=[
                        f"Account '{account}' appeared on {len(hosts)} distinct host(s) ({', '.join(hosts)}) between {_format_utc(first_ts)} and {_format_utc(last_ts)}.",
                        f"Observed source IP(s): {', '.join(ips) if ips else 'None recorded'}.",
                        f"Supporting event IDs: {', '.join(eids)}.",
                    ],
                    analytical_interpretation=(
                        "Multi-host authentication can warrant review for lateral movement or shared "
                        "credentials, though it is also routine for administrators and multi-device users."
                    ),
                    threshold_applied=(
                        f">= {thresholds.multi_host_threshold} distinct non-empty host(s) within "
                        f"{thresholds.multi_host_window_minutes} min (medium severity at >= 3)."
                    ),
                    account=account,
                    accounts=[account],
                    source_ip=ips[0] if len(ips) == 1 else None,
                    source_ips=ips,
                    hosts=hosts,
                    first_seen_utc=first_ts,
                    last_seen_utc=last_ts,
                    event_count=len(cluster),
                    excluded_duplicate_count=collapsed_cnt,
                    supporting_event_ids=eids,
                    supporting_events=supporting,
                    evidence_sources=sources,
                    uncertainty_notes=notes,
                )
            )

    # ------------------------------------------------------------------
    # AUTH-R6: Shared Source IP Across Multiple Accounts (non-null IP only)
    # ------------------------------------------------------------------
    by_ip: dict[str, list[_EvalUnit]] = defaultdict(list)
    for u in eval_units:
        ip = _clean_optional(u.primary.source_ip)
        if ip is not None and _clean_optional(u.primary.account) is not None:
            by_ip[ip].append(u)

    r6_window = timedelta(minutes=thresholds.shared_ip_window_minutes)
    for source_ip, ip_units in sorted(by_ip.items()):
        distinct_accts = {_clean_optional(u.primary.account) for u in ip_units}
        if len(distinct_accts) < thresholds.shared_ip_account_threshold:
            continue

        windows = []
        j = 0
        for i in range(len(ip_units)):
            while (
                j + 1 < len(ip_units)
                and (ip_units[j + 1].primary.timestamp_utc - ip_units[i].primary.timestamp_utc)
                <= r6_window
            ):
                j += 1
            win_accts = {_clean_optional(u.primary.account) for u in ip_units[i : j + 1]}
            if len(win_accts) >= thresholds.shared_ip_account_threshold:
                windows.append((i, j))

        for start_i, end_i in _merge_intervals(windows):
            cluster = ip_units[start_i : end_i + 1]
            supporting, sources, collapsed_cnt = _build_supporting_and_sources(cluster)
            accounts = sorted({a for u in cluster if (a := _clean_optional(u.primary.account))})
            hosts = sorted({h for u in cluster if (h := _clean_optional(u.primary.host))})
            missing_hosts = sum(1 for u in cluster if _clean_optional(u.primary.host) is None)
            first_ts = cluster[0].primary.timestamp_utc
            last_ts = cluster[-1].primary.timestamp_utc
            eids = [u.primary.event_id for u in cluster]
            notes = _collect_common_uncertainty_notes(
                cluster,
                sources=sources,
                within_file_dup_event_ids=within_file_dup_event_ids,
                conflict_event_ids=conflict_event_ids,
                conflict_accounts=conflict_accounts,
                collapsed_cross_file_copies=collapsed_cnt,
                missing_host_count=missing_hosts,
            )
            notes.append(
                "Shared source IPs frequently occur behind corporate NAT, VPN gateways, or shared workstations."
            )

            findings.append(
                DetectionFinding(
                    finding_id=_stable_finding_id(case_id, "AUTH-R6", source_ip, eids),
                    rule_id="AUTH-R6",
                    rule_name="Shared Source IP Across Multiple Accounts",
                    rule_description=(
                        "Flags a non-null source IP address observed authenticating multiple "
                        "distinct accounts inside the configured UTC window."
                    ),
                    finding_type="behavioral_indicator",
                    severity="low",
                    title=f"Source IP {source_ip} used by {len(accounts)} accounts",
                    observed_facts=[
                        f"Source IP '{source_ip}' appeared across {len(accounts)} distinct account(s) ({', '.join(accounts)}) between {_format_utc(first_ts)} and {_format_utc(last_ts)}.",
                        f"Observed host(s): {', '.join(hosts) if hosts else 'None recorded'}.",
                        f"Supporting event IDs: {', '.join(eids)}.",
                    ],
                    analytical_interpretation=(
                        "Multiple accounts sharing one source IP may reflect password spraying or "
                        "credential stuffing, or legitimate NAT/VPN/shared-terminal infrastructure."
                    ),
                    threshold_applied=(
                        f">= {thresholds.shared_ip_account_threshold} distinct accounts from one "
                        f"non-null source IP within {thresholds.shared_ip_window_minutes} min."
                    ),
                    account=None,
                    accounts=accounts,
                    source_ip=source_ip,
                    source_ips=[source_ip],
                    hosts=hosts,
                    first_seen_utc=first_ts,
                    last_seen_utc=last_ts,
                    event_count=len(cluster),
                    excluded_duplicate_count=collapsed_cnt,
                    supporting_event_ids=eids,
                    supporting_events=supporting,
                    evidence_sources=sources,
                    uncertainty_notes=notes,
                )
            )

    # ------------------------------------------------------------------
    # DQ-R1: Conflicting Authentication Event Records (Data Quality)
    # ------------------------------------------------------------------
    for eid, rows in sorted(conflict_rows_by_eid.items()):
        supporting, sources, _ = _build_supporting_and_sources([], raw_events_mode=rows)
        accounts = sorted({a for r in rows if (a := _clean_optional(r.account))})
        ips = sorted({ip for r in rows if (ip := _clean_optional(r.source_ip))})
        hosts = sorted({h for r in rows if (h := _clean_optional(r.host))})
        fps = sorted({r.canonical_fingerprint for r in rows})
        first_ts = rows[0].timestamp_utc
        last_ts = rows[-1].timestamp_utc
        cross_file = len({r.evidence.evidence_id for r in rows}) > 1
        conflict_msgs = [r.conflict_details for r in rows if r.conflict_details]

        notes = [
            "Conflicting records are never automatically merged and were excluded from inflating AUTH-R1..AUTH-R6 counts."
        ]
        if cross_file:
            notes.append(
                "Conflict spans multiple evidence files with the same event_id but differing canonical_fingerprint values."
            )
        if conflict_msgs:
            notes.extend(conflict_msgs)
        flagged = [s.original_filename for s in sources if s.integrity_status in ("mismatch", "missing")]
        if flagged:
            notes.append(
                f"Originating evidence file(s) currently flagged mismatch/missing: {', '.join(flagged)}."
            )

        findings.append(
            DetectionFinding(
                finding_id=_stable_finding_id(case_id, "DQ-R1", eid, [r.id for r in rows]),
                rule_id="DQ-R1",
                rule_name="Conflicting Authentication Event Records",
                rule_description=(
                    "Data-quality indicator flagging authentication records sharing the same "
                    "event_id with differing canonical fingerprints (within a file or across files)."
                ),
                finding_type="data_quality",
                severity="info",
                title=f"Conflicting records for authentication event {eid}",
                observed_facts=[
                    f"Event ID '{eid}' appears in {len(rows)} non-identical record(s) with {len(fps)} distinct canonical fingerprint(s).",
                    f"Originating file(s): {', '.join(s.original_filename for s in sources)}.",
                    f"Time span across records: {_format_utc(first_ts)} to {_format_utc(last_ts)}.",
                ],
                analytical_interpretation=(
                    "This is an evidence-consistency issue, not a confirmed security attack. "
                    "Inspect the originating files and processing provenance to resolve which record "
                    "is authoritative."
                ),
                threshold_applied=(
                    ">= 1 auth record with duplicate_status='conflict' or cross-file differing canonical_fingerprint."
                ),
                account=accounts[0] if len(accounts) == 1 else None,
                accounts=accounts,
                source_ip=ips[0] if len(ips) == 1 else None,
                source_ips=ips,
                hosts=hosts,
                first_seen_utc=first_ts,
                last_seen_utc=last_ts,
                event_count=len(rows),
                excluded_duplicate_count=0,
                supporting_event_ids=[eid],
                supporting_events=supporting,
                evidence_sources=sources,
                uncertainty_notes=notes,
            )
        )

    # Deterministic final ordering: severity DESC, last_seen DESC, rule_id ASC, finding_id ASC
    findings.sort(
        key=lambda f: (
            -SEVERITY_RANK.get(f.severity, 0),
            -f.last_seen_utc.timestamp(),
            f.rule_id,
            f.finding_id,
        )
    )
    return findings, stats
