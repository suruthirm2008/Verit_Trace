"""Read-only service layer for Phase 2 Module 6: Suspicious Activity Detection.

Loads normalized authentication events and completeness/uncertainty metadata from
SQLite using SELECT queries only, then invokes the pure `detection_engine`.
Never mutates database records, processing history, or stored evidence bytes.
"""

from __future__ import annotations

import json
from collections import Counter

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
from app.schemas.detections import (
    DetectionCaseMetadata,
    DetectionEvidenceSource,
    DetectionFacets,
    DetectionReportResponse,
    DetectionSummary,
    DetectionThresholds,
)
from app.schemas.log_processing import ProcessingWarning
from app.services.case_service import get_case_entity
from app.services.detection_engine import (
    ALL_RULE_IDS,
    EngineAuthEvent,
    EngineEvidenceRef,
    run_detection_engine,
)
from app.utils.time_utils import ensure_utc

DETECTION_DISCLAIMER = (
    "Suspicious Activity Detection produces deterministic, rule-based investigation indicators "
    "from normalized authentication events. Findings do NOT prove malicious activity, attack "
    "attribution, or policy violation, and must be reviewed by a human investigator alongside "
    "originating evidence integrity and case context."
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


def get_case_detections(
    db: Session,
    *,
    case_id: str,
    thresholds: DetectionThresholds,
    severity: str = "all",
    rule_id: str = "all",
    account: str | None = None,
    source_ip: str | None = None,
    evidence_id: str | None = None,
    search: str | None = None,
    include_superseded: bool = False,
) -> DetectionReportResponse:
    """Compute deterministic suspicious-activity indicators for a single investigation case."""
    case_entity = get_case_entity(db, case_id)
    evidence_id_clean = evidence_id.strip() if evidence_id else None

    # 1. Load normalized AUTH events strictly scoped to case_id (and optional evidence_id)
    ev_filters = [
        NormalizedEvent.case_id == case_id,
        NormalizedEvent.event_category == EventCategory.AUTH.value,
    ]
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

    engine_events = [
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
            warnings=_parse_warnings(ev.warnings_json),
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
                last_verified_at=(
                    ensure_utc(evidence.last_verified_at)
                    if evidence.last_verified_at is not None
                    else None
                ),
                current_recorded_sha256=evidence.sha256_hash,
            ),
        )
        for ev, evidence, run in rows
    ]

    # 2. Run pure deterministic detection engine
    all_findings, stats = run_detection_engine(
        case_id=case_id,
        raw_events=engine_events,
        thresholds=thresholds,
    )

    # 3. Apply read-only presentation filters AFTER detection math so counts/evidence stay accurate
    filtered = all_findings
    if severity and severity != "all":
        filtered = [f for f in filtered if f.severity == severity]
    if rule_id and rule_id != "all":
        filtered = [f for f in filtered if f.rule_id == rule_id]
    if account and account.strip() and account.strip().lower() != "all":
        acct_lc = account.strip().lower()
        filtered = [f for f in filtered if any(a.lower() == acct_lc for a in f.accounts)]
    if source_ip and source_ip.strip() and source_ip.strip().lower() != "all":
        ip_clean = source_ip.strip()
        filtered = [f for f in filtered if ip_clean in f.source_ips]
    if search and search.strip():
        needle = search.strip().lower()
        filtered = [
            f
            for f in filtered
            if needle in f.title.lower()
            or needle in f.rule_id.lower()
            or needle in f.rule_name.lower()
            or needle in f.analytical_interpretation.lower()
            or any(needle in fact.lower() for fact in f.observed_facts)
            or any(needle in eid.lower() for eid in f.supporting_event_ids)
            or any(needle in a.lower() for a in f.accounts)
            or any(needle in ip.lower() for ip in f.source_ips)
            or any(needle in s.original_filename.lower() for s in f.evidence_sources)
        ]

    # 4. Collect case-level completeness & uncertainty metadata
    rej_filters = [RejectedLogRecord.case_id == case_id]
    non_auth_filters = [
        NormalizedEvent.case_id == case_id,
        NormalizedEvent.event_category == EventCategory.NON_AUTH.value,
    ]
    run_scope_filters = [LogProcessingRun.case_id == case_id]
    ev_scope_filters = [Evidence.case_id == case_id]

    if evidence_id_clean:
        rej_filters.append(RejectedLogRecord.evidence_id == evidence_id_clean)
        non_auth_filters.append(NormalizedEvent.evidence_id == evidence_id_clean)
        run_scope_filters.append(LogProcessingRun.evidence_id == evidence_id_clean)
        ev_scope_filters.append(Evidence.id == evidence_id_clean)

    if not include_superseded:
        rej_filters.append(LogProcessingRun.is_superseded.is_(False))
        non_auth_filters.append(LogProcessingRun.is_superseded.is_(False))

    rejected_count = int(
        db.scalar(
            select(func.count(RejectedLogRecord.id))
            .select_from(RejectedLogRecord)
            .join(LogProcessingRun, RejectedLogRecord.ingestion_run_id == LogProcessingRun.id)
            .where(*rej_filters)
        )
        or 0
    )
    non_auth_count = int(
        db.scalar(
            select(func.count(NormalizedEvent.id))
            .select_from(NormalizedEvent)
            .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
            .where(*non_auth_filters)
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

    # 5. Summary counts reflect filtered findings returned (consistent with UI cards)
    sev_counts = Counter(f.severity for f in filtered)
    rule_counts = {rid: sum(1 for f in filtered if f.rule_id == rid) for rid in ALL_RULE_IDS}

    summary = DetectionSummary(
        total_findings=len(filtered),
        high_count=sev_counts.get("high", 0),
        medium_count=sev_counts.get("medium", 0),
        low_count=sev_counts.get("low", 0),
        info_count=sev_counts.get("info", 0),
        by_rule=rule_counts,
        raw_auth_events_count=stats.raw_auth_events_count,
        evaluated_auth_events_count=stats.evaluated_auth_events_count,
        excluded_within_file_duplicates_count=stats.excluded_within_file_duplicates_count,
        collapsed_cross_file_copies_count=stats.collapsed_cross_file_copies_count,
        conflict_auth_events_count=stats.conflict_auth_events_count,
        cross_file_conflict_events_count=stats.cross_file_conflict_events_count,
        missing_source_ip_events_count=stats.missing_source_ip_events_count,
        missing_host_events_count=stats.missing_host_events_count,
        case_non_auth_events_count=non_auth_count,
        case_rejected_records_count=rejected_count,
        case_unprocessed_evidence_count=len(unprocessed_filenames),
        unprocessed_evidence_filenames=unprocessed_filenames,
        case_failed_runs_count=failed_runs_count,
        case_flagged_evidence_count=len(flagged_filenames),
        flagged_evidence_filenames=flagged_filenames,
        case_superseded_runs_count=superseded_runs_count,
    )

    # 6. Case-level filter facets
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
                NormalizedEvent.event_category == EventCategory.AUTH.value,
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

    facet_accounts = sorted({ev.account for ev in engine_events if ev.account and ev.account.strip()})
    facet_ips = sorted({ev.source_ip for ev in engine_events if ev.source_ip and ev.source_ip.strip()})
    evidence_sources = [
        DetectionEvidenceSource(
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

    return DetectionReportResponse(
        case=DetectionCaseMetadata(
            id=case_entity.id,
            title=case_entity.title,
            status=case_entity.status,
        ),
        disclaimer=DETECTION_DISCLAIMER,
        thresholds=thresholds,
        summary=summary,
        findings=filtered,
        facets=DetectionFacets(
            accounts=facet_accounts,
            source_ips=facet_ips,
            rule_ids=list(ALL_RULE_IDS),
            evidence_sources=evidence_sources,
        ),
        include_superseded=include_superseded,
    )
