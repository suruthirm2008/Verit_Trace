"""Read-only service layer for Phase 2 Module 7: Event Correlation.

Performs SELECT queries only across existing Phase 1 tables and invokes pure
`detection_engine` (Module 6) and `correlation_engine` (Module 7) without
modifying Modules 1–6, database records, or stored evidence bytes.
"""

from __future__ import annotations

import json

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from app.models.evidence import Evidence, IntegrityStatus
from app.models.log_processing import (
    EventCategory,
    LogProcessingRun,
    NormalizedEvent,
    ProcessingRunStatus,
    RejectedLogRecord,
)
from app.schemas.correlation import (
    CorrelationCaseMetadata,
    CorrelationEvidenceSource,
    CorrelationFacets,
    CorrelationReportResponse,
    CorrelationSummary,
    CorrelationThresholds,
)
from app.schemas.detections import DetectionThresholds
from app.schemas.log_processing import ProcessingWarning
from app.services.case_service import get_case_entity
from app.services.correlation_engine import (
    ALL_CORR_RULE_IDS,
    MAX_CORRELATION_LINKS,
    CorrEvidenceRef,
    CorrNormalizedEvent,
    run_correlation_engine,
)
from app.services.detection_engine import (
    EngineAuthEvent,
    EngineEvidenceRef,
    run_detection_engine,
)
from app.utils.time_utils import ensure_utc

CORRELATION_DISCLAIMER = (
    "Event Correlation surfaces deterministic attribute and temporal relationships between "
    "normalized events. Correlated events or candidate groups do NOT prove shared causality, "
    "authorized/unauthorized session ownership, malicious intent, or data exfiltration. "
    "Review matched facts, missing fields, and evidence integrity before drawing conclusions."
)


def _parse_warnings(raw_json: str | None) -> tuple[ProcessingWarning, ...]:
    if not raw_json:
        return ()
    try:
        parsed = json.loads(raw_json)
        if isinstance(parsed, list):
            return tuple(
                ProcessingWarning(
                    code=str(item.get("code", "warning")),
                    message=str(item.get("message", "")),
                )
                for item in parsed
                if isinstance(item, dict)
            )
    except json.JSONDecodeError:
        pass
    return ()


def get_case_correlations(
    db: Session,
    *,
    case_id: str,
    thresholds: CorrelationThresholds,
    confidence_tier: str = "all",
    rule_id: str = "all",
    account: str | None = None,
    source_ip: str | None = None,
    host: str | None = None,
    resource: str | None = None,
    evidence_id: str | None = None,
    search: str | None = None,
    include_superseded: bool = False,
    include_contextual_markers: bool = False,
) -> CorrelationReportResponse:
    """Reconstruct evidence-traceable cross-category correlations for one case."""
    case_entity = get_case_entity(db, case_id)
    evidence_id_clean = evidence_id.strip() if evidence_id else None

    ev_filters = [NormalizedEvent.case_id == case_id]
    if evidence_id_clean:
        ev_filters.append(NormalizedEvent.evidence_id == evidence_id_clean)
    if not include_superseded:
        ev_filters.append(LogProcessingRun.is_superseded.is_(False))

    rows = db.execute(
        select(NormalizedEvent, Evidence, LogProcessingRun)
        .join(Evidence, NormalizedEvent.evidence_id == Evidence.id)
        .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
        .where(*ev_filters)
    ).all()

    corr_events: list[CorrNormalizedEvent] = []
    auth_engine_events: list[EngineAuthEvent] = []

    for ev, evidence, run in rows:
        warnings = _parse_warnings(ev.warnings_json)
        last_ver = (
            ensure_utc(evidence.last_verified_at)
            if evidence.last_verified_at is not None
            else None
        )
        corr_events.append(
            CorrNormalizedEvent(
                id=ev.id,
                ingestion_run_id=ev.ingestion_run_id,
                run_is_superseded=run.is_superseded,
                case_id=ev.case_id,
                external_case_id=ev.external_case_id,
                event_id=ev.event_id,
                timestamp_utc=ensure_utc(ev.timestamp_utc),
                raw_timestamp=ev.raw_timestamp,
                host=ev.host,
                account=ev.account,
                source_ip=ev.source_ip,
                action=ev.action,
                outcome=ev.outcome,
                event_type=ev.event_type,
                event_category=ev.event_category,
                resource=ev.resource,
                details=ev.details,
                record_origin=ev.record_origin,
                source_reference=ev.source_reference,
                duplicate_status=ev.duplicate_status,
                duplicate_of_event_id=ev.duplicate_of_event_id,
                canonical_fingerprint=ev.canonical_fingerprint,
                conflict_details=ev.conflict_details,
                warnings=warnings,
                created_at=ensure_utc(ev.created_at),
                evidence_sha256=ev.evidence_sha256,
                source_row_or_index=ev.source_row_or_index,
                record_index=ev.record_index,
                evidence=CorrEvidenceRef(
                    evidence_id=evidence.id,
                    original_filename=evidence.original_filename,
                    file_type=evidence.file_type,
                    storage_reference=evidence.storage_reference,
                    integrity_status=evidence.integrity_status,
                    last_verified_at=last_ver,
                    current_recorded_sha256=evidence.sha256_hash,
                ),
            )
        )
        if ev.event_category == EventCategory.AUTH.value:
            auth_engine_events.append(
                EngineAuthEvent(
                    id=ev.id,
                    ingestion_run_id=ev.ingestion_run_id,
                    run_is_superseded=run.is_superseded,
                    case_id=ev.case_id,
                    external_case_id=ev.external_case_id,
                    event_id=ev.event_id,
                    timestamp_utc=ensure_utc(ev.timestamp_utc),
                    raw_timestamp=ev.raw_timestamp,
                    host=ev.host,
                    account=ev.account,
                    source_ip=ev.source_ip,
                    action=ev.action,
                    outcome=ev.outcome,
                    event_type=ev.event_type,
                    event_category=ev.event_category,
                    resource=ev.resource,
                    details=ev.details,
                    record_origin=ev.record_origin,
                    source_reference=ev.source_reference,
                    duplicate_status=ev.duplicate_status,
                    duplicate_of_event_id=ev.duplicate_of_event_id,
                    canonical_fingerprint=ev.canonical_fingerprint,
                    conflict_details=ev.conflict_details,
                    warnings=warnings,
                    created_at=ensure_utc(ev.created_at),
                    evidence_sha256=ev.evidence_sha256,
                    source_row_or_index=ev.source_row_or_index,
                    record_index=ev.record_index,
                    evidence=EngineEvidenceRef(
                        evidence_id=evidence.id,
                        original_filename=evidence.original_filename,
                        file_type=evidence.file_type,
                        storage_reference=evidence.storage_reference,
                        integrity_status=evidence.integrity_status,
                        last_verified_at=last_ver,
                        current_recorded_sha256=evidence.sha256_hash,
                    ),
                )
            )

    detection_findings, _ = run_detection_engine(
        case_id=case_id,
        raw_events=auth_engine_events,
        thresholds=DetectionThresholds(),
    )

    all_links, all_groups, contextual_markers, detection_anchors, stats = run_correlation_engine(
        case_id=case_id,
        raw_events=corr_events,
        detection_findings=detection_findings,
        thresholds=thresholds,
    )

    # Post-computation presentation filtering
    filtered_links = all_links
    if confidence_tier and confidence_tier != "all":
        filtered_links = [l for l in filtered_links if l.confidence_tier == confidence_tier]
    if rule_id and rule_id != "all":
        filtered_links = [l for l in filtered_links if l.rule_id == rule_id]
    if account and account.strip() and account.strip().lower() != "all":
        acct_lc = account.strip().lower()
        filtered_links = [
            l
            for l in filtered_links
            if l.source_event.account.lower() == acct_lc
            or (l.target_event is not None and l.target_event.account.lower() == acct_lc)
            or any(r.account.lower() == acct_lc for r in l.related_events)
        ]
    if source_ip and source_ip.strip() and source_ip.strip().lower() != "all":
        ip_val = source_ip.strip()
        filtered_links = [
            l
            for l in filtered_links
            if l.source_event.source_ip == ip_val
            or (l.target_event is not None and l.target_event.source_ip == ip_val)
            or any(r.source_ip == ip_val for r in l.related_events)
        ]
    if host and host.strip() and host.strip().lower() != "all":
        host_lc = host.strip().lower()
        filtered_links = [
            l
            for l in filtered_links
            if l.source_event.host.lower() == host_lc
            or (l.target_event is not None and l.target_event.host.lower() == host_lc)
            or any(r.host.lower() == host_lc for r in l.related_events)
        ]
    if resource and resource.strip() and resource.strip().lower() != "all":
        res_lc = resource.strip().lower()
        filtered_links = [
            l
            for l in filtered_links
            if l.source_event.resource.lower() == res_lc
            or (l.target_event is not None and l.target_event.resource.lower() == res_lc)
            or any(r.resource.lower() == res_lc for r in l.related_events)
        ]
    if search and search.strip():
        needle = search.strip().lower()
        filtered_links = [
            l
            for l in filtered_links
            if needle in l.title.lower()
            or needle in l.rule_id.lower()
            or needle in l.relationship_type.lower()
            or needle in l.source_event.event_id.lower()
            or (l.target_event is not None and needle in l.target_event.event_id.lower())
            or needle in l.source_event.resource.lower()
            or any(needle in s.original_filename.lower() for s in l.evidence_sources)
            or any(needle in fid.lower() for fid in l.linked_finding_ids)
        ]

    filtered_groups = all_groups
    if account and account.strip() and account.strip().lower() != "all":
        acct_lc = account.strip().lower()
        filtered_groups = [g for g in filtered_groups if g.account.lower() == acct_lc]
    if source_ip and source_ip.strip() and source_ip.strip().lower() != "all":
        filtered_groups = [g for g in filtered_groups if g.source_ip == source_ip.strip()]
    if host and host.strip() and host.strip().lower() != "all":
        host_lc = host.strip().lower()
        filtered_groups = [g for g in filtered_groups if g.host.lower() == host_lc]
    if resource and resource.strip() and resource.strip().lower() != "all":
        res_lc = resource.strip().lower()
        filtered_groups = [
            g for g in filtered_groups if any(ev.resource.lower() == res_lc for ev in g.events)
        ]
    if search and search.strip():
        needle = search.strip().lower()
        filtered_groups = [
            g
            for g in filtered_groups
            if needle in g.title.lower()
            or needle in g.account.lower()
            or needle in g.host.lower()
            or needle in g.source_ip.lower()
            or any(needle in eid.lower() for eid in g.event_ids)
            or any(needle in s.original_filename.lower() for s in g.evidence_sources)
        ]

    # Case-level completeness & uncertainty statistics
    rej_filters = [RejectedLogRecord.case_id == case_id]
    run_scope_filters = [LogProcessingRun.case_id == case_id]
    ev_scope_filters = [Evidence.case_id == case_id]
    if evidence_id_clean:
        rej_filters.append(RejectedLogRecord.evidence_id == evidence_id_clean)
        run_scope_filters.append(LogProcessingRun.evidence_id == evidence_id_clean)
        ev_scope_filters.append(Evidence.id == evidence_id_clean)
    if not include_superseded:
        rej_filters.append(LogProcessingRun.is_superseded.is_(False))

    rejected_count = int(
        db.scalar(
            select(func.count(RejectedLogRecord.id))
            .select_from(RejectedLogRecord)
            .join(LogProcessingRun, RejectedLogRecord.ingestion_run_id == LogProcessingRun.id)
            .where(*rej_filters)
        )
        or 0
    )
    superseded_runs_count = int(
        db.scalar(
            select(func.count(LogProcessingRun.id)).where(
                *run_scope_filters,
                LogProcessingRun.is_superseded.is_(True),
            )
        )
        or 0
    )
    failed_runs_count = int(
        db.scalar(
            select(func.count(LogProcessingRun.id)).where(
                *run_scope_filters,
                LogProcessingRun.status == ProcessingRunStatus.FAILED.value,
            )
        )
        or 0
    )

    scoped_evidence = db.scalars(
        select(Evidence).where(*ev_scope_filters).order_by(Evidence.original_filename.asc(), Evidence.id.asc())
    ).all()
    processed_ev_ids = set(
        db.scalars(
            select(LogProcessingRun.evidence_id).where(
                *run_scope_filters,
                LogProcessingRun.is_superseded.is_(False),
                LogProcessingRun.status.in_(
                    [
                        ProcessingRunStatus.COMPLETED.value,
                        ProcessingRunStatus.COMPLETED_WITH_ERRORS.value,
                    ]
                ),
            )
        ).all()
    )
    unprocessed_filenames = [
        ev.original_filename for ev in scoped_evidence if ev.id not in processed_ev_ids
    ]
    flagged_filenames = [
        ev.original_filename
        for ev in scoped_evidence
        if ev.integrity_status in (IntegrityStatus.MISMATCH.value, IntegrityStatus.MISSING.value)
    ]

    case_ev_counts = db.execute(
        select(
            Evidence.id,
            Evidence.original_filename,
            Evidence.file_type,
            Evidence.storage_reference,
            Evidence.integrity_status,
            Evidence.last_verified_at,
            func.count(NormalizedEvent.id).label("event_count"),
        )
        .select_from(Evidence)
        .outerjoin(
            NormalizedEvent,
            and_(
                NormalizedEvent.evidence_id == Evidence.id,
                NormalizedEvent.case_id == case_id,
                NormalizedEvent.ingestion_run_id.in_(
                    select(LogProcessingRun.id).where(
                        LogProcessingRun.case_id == case_id,
                        *([] if include_superseded else [LogProcessingRun.is_superseded.is_(False)]),
                    )
                ),
            ),
        )
        .where(Evidence.case_id == case_id)
        .group_by(
            Evidence.id,
            Evidence.original_filename,
            Evidence.file_type,
            Evidence.storage_reference,
            Evidence.integrity_status,
            Evidence.last_verified_at,
        )
        .order_by(Evidence.original_filename.asc(), Evidence.id.asc())
    ).all()

    evidence_sources = [
        CorrelationEvidenceSource(
            evidence_id=row.id,
            original_filename=row.original_filename,
            file_type=row.file_type,
            storage_reference=row.storage_reference,
            integrity_status=row.integrity_status,
            last_verified_at=(
                ensure_utc(row.last_verified_at) if row.last_verified_at is not None else None
            ),
            event_count=int(row.event_count or 0),
        )
        for row in case_ev_counts
    ]

    by_rule = {rid: sum(1 for l in filtered_links if l.rule_id == rid) for rid in ALL_CORR_RULE_IDS}

    summary = CorrelationSummary(
        total_candidate_groups=len(filtered_groups),
        total_correlations=len(filtered_links),
        directly_observed_count=sum(
            1 for l in filtered_links if l.confidence_tier == "directly_observed"
        ),
        possible_review_count=sum(
            1 for l in filtered_links if l.confidence_tier == "possible_review"
        ),
        weak_ambiguous_count=sum(
            1 for l in filtered_links if l.confidence_tier == "weak_ambiguous"
        ),
        contradictory_or_missing_count=sum(
            1 for l in filtered_links if l.confidence_tier == "contradictory_or_missing"
        ),
        by_rule=by_rule,
        links_truncated=stats.links_truncated,
        max_links_cap=MAX_CORRELATION_LINKS,
        raw_events_count=stats.raw_events_count,
        evaluated_events_count=stats.evaluated_events_count,
        excluded_within_file_duplicates_count=stats.excluded_within_file_duplicates_count,
        collapsed_cross_file_copies_count=stats.collapsed_cross_file_copies_count,
        conflict_events_count=stats.conflict_events_count,
        cross_file_conflict_events_count=stats.cross_file_conflict_events_count,
        contextual_markers_count=len(contextual_markers),
        detection_anchors_count=len(detection_anchors),
        missing_source_ip_events_count=stats.missing_source_ip_events_count,
        missing_host_events_count=stats.missing_host_events_count,
        case_rejected_records_count=rejected_count,
        case_unprocessed_evidence_count=len(unprocessed_filenames),
        unprocessed_evidence_filenames=unprocessed_filenames,
        case_failed_runs_count=failed_runs_count,
        case_flagged_evidence_count=len(flagged_filenames),
        flagged_evidence_filenames=flagged_filenames,
        case_superseded_runs_count=superseded_runs_count,
    )

    return CorrelationReportResponse(
        case=CorrelationCaseMetadata(
            id=case_entity.id,
            title=case_entity.title,
            status=case_entity.status,
        ),
        disclaimer=CORRELATION_DISCLAIMER,
        thresholds=thresholds,
        summary=summary,
        candidate_groups=filtered_groups,
        correlations=filtered_links,
        contextual_markers=contextual_markers if include_contextual_markers else [],
        detection_anchors=detection_anchors,
        facets=CorrelationFacets(
            accounts=sorted({e.account for e in corr_events if e.account and e.account.strip()}),
            source_ips=sorted({e.source_ip for e in corr_events if e.source_ip and e.source_ip.strip()}),
            hosts=sorted({e.host for e in corr_events if e.host and e.host.strip()}),
            resources=sorted({e.resource for e in corr_events if e.resource and e.resource.strip()}),
            rule_ids=list(ALL_CORR_RULE_IDS),
            evidence_sources=evidence_sources,
        ),
        include_superseded=include_superseded,
        include_contextual_markers=include_contextual_markers,
    )
