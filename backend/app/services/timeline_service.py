"""Read-only service layer for Phase 2 Module 5: Incident Timeline Reconstruction.

Strictly performs SELECT queries against existing Phase 1 tables (`normalized_events`,
`log_processing_runs`, `rejected_log_records`, and `evidence`). Never reprocesses,
mutates, or deletes records or original evidence files.
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session

from app.core.exceptions import ValidationError
from app.models.evidence import Evidence, IntegrityStatus
from app.models.log_processing import (
    DuplicateClassification,
    EventCategory,
    LogProcessingRun,
    NormalizedEvent,
    ProcessingRunStatus,
    RejectedLogRecord,
)
from app.schemas.log_processing import ProcessingWarning
from app.schemas.timeline import (
    TimelineCaseMetadata,
    TimelineEventItem,
    TimelineEvidenceFacet,
    TimelineFacets,
    TimelineResponse,
    TimelineSummary,
)
from app.services.case_service import get_case_entity


def _parse_warnings(raw_json: str | None) -> list[ProcessingWarning]:
    """Decode stored JSON warning payloads without depending on private helpers."""
    if not raw_json:
        return []
    try:
        parsed = json.loads(raw_json)
        if isinstance(parsed, list):
            return [
                ProcessingWarning(
                    code=str(item.get("code", "warning")),
                    message=str(item.get("message", "")),
                )
                for item in parsed
                if isinstance(item, dict)
            ]
    except json.JSONDecodeError:
        pass
    return []


def _parse_iso_utc_filter(raw_value: str | None, param_name: str) -> datetime | None:
    """Validate and convert an ISO-8601 query timestamp (requiring explicit timezone) to UTC."""
    if raw_value is None:
        return None
    stripped = raw_value.strip()
    if not stripped:
        return None

    if "T" not in stripped and "t" not in stripped and " " not in stripped:
        raise ValidationError(
            f"Parameter '{param_name}' must be a full ISO-8601 datetime including time and timezone (e.g., 2026-12-20T18:40:00Z).",
            error_code="invalid_timestamp",
        )

    try:
        dt = datetime.fromisoformat(stripped)
    except ValueError as exc:
        raise ValidationError(
            f"Parameter '{param_name}' value '{stripped}' is not a valid ISO-8601 datetime.",
            error_code="invalid_timestamp",
        ) from exc

    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValidationError(
            f"Parameter '{param_name}' value '{stripped}' is missing a required timezone offset or 'Z'.",
            error_code="missing_timezone",
        )

    return dt.astimezone(timezone.utc)


def _has_timezone_offset_difference(raw_timestamp: str) -> bool:
    """Return True when the original raw timestamp carried a non-UTC offset."""
    stripped = raw_timestamp.strip()
    if not stripped:
        return False
    try:
        dt = datetime.fromisoformat(stripped)
    except ValueError:
        return False
    if dt.tzinfo is None or dt.utcoffset() is None:
        return False
    return dt.utcoffset() != timedelta(0)


def _serialize_timeline_item(
    event: NormalizedEvent,
    evidence: Evidence,
    run: LogProcessingRun,
) -> TimelineEventItem:
    return TimelineEventItem(
        id=event.id,
        ingestion_run_id=event.ingestion_run_id,
        run_is_superseded=run.is_superseded,
        case_id=event.case_id,
        external_case_id=event.external_case_id,
        timestamp_utc=event.timestamp_utc,
        raw_timestamp=event.raw_timestamp,
        has_timezone_difference=_has_timezone_offset_difference(event.raw_timestamp),
        event_id=event.event_id,
        host=event.host,
        account=event.account,
        source_ip=event.source_ip,
        action=event.action,
        outcome=event.outcome,
        event_type=event.event_type,
        event_category=event.event_category,  # type: ignore[arg-type]
        resource=event.resource,
        details=event.details,
        duplicate_status=event.duplicate_status,  # type: ignore[arg-type]
        duplicate_of_event_id=event.duplicate_of_event_id,
        canonical_fingerprint=event.canonical_fingerprint,
        conflict_details=event.conflict_details,
        warnings=_parse_warnings(event.warnings_json),
        evidence_id=event.evidence_id,
        original_filename=event.original_filename,
        evidence_file_type=evidence.file_type,
        evidence_storage_reference=evidence.storage_reference,
        evidence_sha256=event.evidence_sha256,
        current_recorded_sha256=evidence.sha256_hash,
        hash_matches_current_baseline=(event.evidence_sha256 == evidence.sha256_hash),
        evidence_integrity_status=evidence.integrity_status,  # type: ignore[arg-type]
        evidence_last_verified_at=evidence.last_verified_at,
        source_row_or_index=event.source_row_or_index,
        record_index=event.record_index,
        record_origin=event.record_origin,
        source_reference=event.source_reference,
        created_at=event.created_at,
    )


def get_case_timeline(
    db: Session,
    *,
    case_id: str,
    start_time: str | None = None,
    end_time: str | None = None,
    evidence_id: str | None = None,
    account: str | None = None,
    source_ip: str | None = None,
    event_type: str | None = None,
    outcome: str | None = None,
    event_category: str = "auth",
    duplicate_status: str = "all",
    search: str | None = None,
    sort_order: str = "asc",
    include_superseded: bool = False,
    page: int = 1,
    page_size: int = 50,
) -> TimelineResponse:
    """Reconstruct a deterministic, evidence-traceable chronological timeline for a case."""
    case_entity = get_case_entity(db, case_id)

    start_dt = _parse_iso_utc_filter(start_time, "start_time")
    end_dt = _parse_iso_utc_filter(end_time, "end_time")
    if start_dt is not None and end_dt is not None and start_dt > end_dt:
        raise ValidationError(
            "Parameter 'start_time' must be earlier than or equal to 'end_time'.",
            error_code="invalid_time_range",
        )

    # 1. Build base event filter conditions (always strictly scoped to case_id)
    filters = [NormalizedEvent.case_id == case_id]

    evidence_id_clean = evidence_id.strip() if evidence_id else None
    if evidence_id_clean:
        filters.append(NormalizedEvent.evidence_id == evidence_id_clean)

    if not include_superseded:
        filters.append(LogProcessingRun.is_superseded.is_(False))

    if start_dt is not None:
        filters.append(NormalizedEvent.timestamp_utc >= start_dt)
    if end_dt is not None:
        filters.append(NormalizedEvent.timestamp_utc <= end_dt)

    if event_category and event_category != "all":
        filters.append(NormalizedEvent.event_category == event_category)

    if account and account.strip() and account.strip().lower() != "all":
        filters.append(func.lower(NormalizedEvent.account) == account.strip().lower())

    if source_ip and source_ip.strip() and source_ip.strip().lower() != "all":
        filters.append(NormalizedEvent.source_ip == source_ip.strip())

    if event_type and event_type.strip() and event_type.strip().lower() != "all":
        filters.append(func.lower(NormalizedEvent.event_type) == event_type.strip().lower())

    if outcome and outcome.strip() and outcome.strip().lower() != "all":
        filters.append(func.lower(NormalizedEvent.outcome) == outcome.strip().lower())

    if duplicate_status and duplicate_status != "all":
        filters.append(NormalizedEvent.duplicate_status == duplicate_status)

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                NormalizedEvent.event_id.ilike(pattern),
                NormalizedEvent.account.ilike(pattern),
                NormalizedEvent.host.ilike(pattern),
                NormalizedEvent.source_ip.ilike(pattern),
                NormalizedEvent.action.ilike(pattern),
                NormalizedEvent.event_type.ilike(pattern),
                NormalizedEvent.resource.ilike(pattern),
                NormalizedEvent.details.ilike(pattern),
                NormalizedEvent.original_filename.ilike(pattern),
            )
        )

    # 2. Aggregate summary counts & time bounds across ALL matching rows (before pagination)
    lower_outcome = func.lower(NormalizedEvent.outcome)
    agg_row = db.execute(
        select(
            func.count(NormalizedEvent.id).label("total"),
            func.min(NormalizedEvent.timestamp_utc).label("earliest"),
            func.max(NormalizedEvent.timestamp_utc).label("latest"),
            func.coalesce(func.sum(case((lower_outcome == "success", 1), else_=0)), 0).label("success_count"),
            func.coalesce(func.sum(case((lower_outcome == "failed", 1), else_=0)), 0).label("failed_count"),
            func.coalesce(func.sum(case((lower_outcome == "denied", 1), else_=0)), 0).label("denied_count"),
            func.coalesce(func.sum(case((lower_outcome == "blocked", 1), else_=0)), 0).label("blocked_count"),
            func.coalesce(
                func.sum(
                    case(
                        (lower_outcome.notin_(["success", "failed", "denied", "blocked"]), 1),
                        else_=0,
                    )
                ),
                0,
            ).label("other_outcome_count"),
            func.coalesce(
                func.sum(case((NormalizedEvent.event_category == EventCategory.AUTH.value, 1), else_=0)),
                0,
            ).label("auth_count"),
            func.coalesce(
                func.sum(case((NormalizedEvent.event_category == EventCategory.NON_AUTH.value, 1), else_=0)),
                0,
            ).label("non_auth_count"),
            func.coalesce(
                func.sum(
                    case((NormalizedEvent.duplicate_status == DuplicateClassification.UNIQUE.value, 1), else_=0)
                ),
                0,
            ).label("unique_count"),
            func.coalesce(
                func.sum(
                    case(
                        (NormalizedEvent.duplicate_status == DuplicateClassification.EXACT_DUPLICATE.value, 1),
                        else_=0,
                    )
                ),
                0,
            ).label("exact_duplicate_count"),
            func.coalesce(
                func.sum(
                    case(
                        (NormalizedEvent.duplicate_status == DuplicateClassification.EQUIVALENT_DUPLICATE.value, 1),
                        else_=0,
                    )
                ),
                0,
            ).label("equivalent_duplicate_count"),
            func.coalesce(
                func.sum(
                    case((NormalizedEvent.duplicate_status == DuplicateClassification.CONFLICT.value, 1), else_=0)
                ),
                0,
            ).label("conflict_count"),
        )
        .select_from(NormalizedEvent)
        .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
        .where(*filters)
    ).one()

    total = int(agg_row.total or 0)
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    # 3. Fetch paginated chronological rows with deterministic cross-file tie-breaking
    if sort_order == "desc":
        order_clauses = (
            NormalizedEvent.timestamp_utc.desc(),
            NormalizedEvent.event_id.desc(),
            NormalizedEvent.original_filename.desc(),
            NormalizedEvent.record_index.desc(),
            NormalizedEvent.id.desc(),
        )
    else:
        order_clauses = (
            NormalizedEvent.timestamp_utc.asc(),
            NormalizedEvent.event_id.asc(),
            NormalizedEvent.original_filename.asc(),
            NormalizedEvent.record_index.asc(),
            NormalizedEvent.id.asc(),
        )

    rows = db.execute(
        select(NormalizedEvent, Evidence, LogProcessingRun)
        .join(Evidence, NormalizedEvent.evidence_id == Evidence.id)
        .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
        .where(*filters)
        .order_by(*order_clauses)
        .limit(page_size)
        .offset(offset)
    ).all()

    items = [_serialize_timeline_item(ev, evidence, run) for ev, evidence, run in rows]

    # 4. Case-level completeness & uncertainty metrics (scoped to evidence_id if selected)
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

    case_non_auth_count = int(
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

    processed_evidence_ids = set(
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
        ev.original_filename for ev in scoped_evidence if ev.id not in processed_evidence_ids
    ]
    flagged_filenames = [
        ev.original_filename
        for ev in scoped_evidence
        if ev.integrity_status in (IntegrityStatus.MISMATCH.value, IntegrityStatus.MISSING.value)
    ]

    # 5. Compute filter facets strictly from active case runs (unaffected by narrow dropdown filters)
    facet_base_filters = [NormalizedEvent.case_id == case_id]
    if not include_superseded:
        facet_base_filters.append(LogProcessingRun.is_superseded.is_(False))

    accounts = sorted(
        {
            str(val)
            for val in db.scalars(
                select(NormalizedEvent.account)
                .distinct()
                .select_from(NormalizedEvent)
                .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
                .where(*facet_base_filters)
            ).all()
            if val
        }
    )
    source_ips = sorted(
        {
            str(val)
            for val in db.scalars(
                select(NormalizedEvent.source_ip)
                .distinct()
                .select_from(NormalizedEvent)
                .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
                .where(*facet_base_filters, NormalizedEvent.source_ip.is_not(None))
            ).all()
            if val
        }
    )
    event_types = sorted(
        {
            str(val)
            for val in db.scalars(
                select(NormalizedEvent.event_type)
                .distinct()
                .select_from(NormalizedEvent)
                .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
                .where(*facet_base_filters)
            ).all()
            if val
        }
    )
    outcomes = sorted(
        {
            str(val)
            for val in db.scalars(
                select(NormalizedEvent.outcome)
                .distinct()
                .select_from(NormalizedEvent)
                .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
                .where(*facet_base_filters)
            ).all()
            if val
        }
    )

    ev_counts_rows = db.execute(
        select(
            Evidence.id,
            Evidence.original_filename,
            Evidence.file_type,
            Evidence.integrity_status,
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
                        *(
                            []
                            if include_superseded
                            else [LogProcessingRun.is_superseded.is_(False)]
                        ),
                    )
                ),
            ),
        )
        .where(Evidence.case_id == case_id)
        .group_by(Evidence.id, Evidence.original_filename, Evidence.file_type, Evidence.integrity_status)
        .order_by(Evidence.original_filename.asc(), Evidence.id.asc())
    ).all()

    evidence_sources = [
        TimelineEvidenceFacet(
            id=row.id,
            original_filename=row.original_filename,
            file_type=row.file_type,
            integrity_status=row.integrity_status,
            event_count=int(row.event_count or 0),
        )
        for row in ev_counts_rows
    ]

    summary = TimelineSummary(
        total_matching_events=total,
        earliest_timestamp_utc=agg_row.earliest,
        latest_timestamp_utc=agg_row.latest,
        success_count=int(agg_row.success_count or 0),
        failed_count=int(agg_row.failed_count or 0),
        denied_count=int(agg_row.denied_count or 0),
        blocked_count=int(agg_row.blocked_count or 0),
        other_outcome_count=int(agg_row.other_outcome_count or 0),
        auth_count=int(agg_row.auth_count or 0),
        non_auth_count=int(agg_row.non_auth_count or 0),
        unique_count=int(agg_row.unique_count or 0),
        exact_duplicate_count=int(agg_row.exact_duplicate_count or 0),
        equivalent_duplicate_count=int(agg_row.equivalent_duplicate_count or 0),
        conflict_count=int(agg_row.conflict_count or 0),
        case_rejected_records_count=rejected_count,
        case_non_auth_events_count=case_non_auth_count,
        case_unprocessed_evidence_count=len(unprocessed_filenames),
        unprocessed_evidence_filenames=unprocessed_filenames,
        case_failed_runs_count=failed_runs_count,
        case_flagged_evidence_count=len(flagged_filenames),
        flagged_evidence_filenames=flagged_filenames,
        case_superseded_runs_count=superseded_runs_count,
    )

    return TimelineResponse(
        case=TimelineCaseMetadata(
            id=case_entity.id,
            title=case_entity.title,
            status=case_entity.status,
        ),
        items=items,
        summary=summary,
        facets=TimelineFacets(
            accounts=accounts,
            source_ips=source_ips,
            event_types=event_types,
            outcomes=outcomes,
            evidence_sources=evidence_sources,
        ),
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
        sort_order=sort_order,  # type: ignore[arg-type]
        event_category=event_category,  # type: ignore[arg-type]
        include_superseded=include_superseded,
    )
