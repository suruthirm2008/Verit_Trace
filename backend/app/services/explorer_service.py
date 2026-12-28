"""Read-only service layer for Phase 2 Module 8: Evidence Explorer.

Strict guarantees:
- All database access is SELECT-only (never updates `Evidence.integrity_status`,
  `last_verified_at`, processing history, or activity logs).
- All vault reads open original files in binary read-only mode (`'rb'`) through
  `resolve_evidence_path` (UUID validation + strict vault path confinement).
- Preview enforces bounded limits: max 128 KB raw text excerpt, max 50 CSV rows/page,
  max 25 JSON records/items/page.
- Computes SHA-256 of read bytes in memory and compares against the recorded DB
  baseline strictly for informational preview labeling — never as a substitute
  for an explicit verification run via Person 4's Integrity service.
- Never exposes OS filesystem paths.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
from typing import Any

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.core.config import Settings
from app.core.exceptions import ResourceNotFoundError, StorageError, ValidationError
from app.models.activity_log import ActivityLog
from app.models.case import InvestigationCase
from app.models.evidence import Evidence, IntegrityStatus
from app.models.integrity import IntegrityCheckRecord
from app.models.log_processing import (
    DuplicateClassification,
    EventCategory,
    LogProcessingRun,
    NormalizedEvent,
    ProcessingRunStatus,
    RejectedLogRecord,
)
from app.schemas.activity import ActivityLogResponse
from app.schemas.correlation import CorrelationThresholds
from app.schemas.detections import DetectionThresholds
from app.schemas.explorer import (
    ExplorerCaseContext,
    ExplorerCorrelationGroupRef,
    ExplorerCorrelationLinkRef,
    ExplorerDetectionRef,
    ExplorerEvidenceDetailResponse,
    ExplorerEvidenceListItem,
    ExplorerEvidenceListResponse,
    ExplorerPreviewResponse,
    ExplorerTimelineSummary,
)
from app.schemas.integrity import IntegrityHistoryItemResponse
from app.schemas.log_processing import LogProcessingRunResponse, ProcessingWarning
from app.services.case_service import get_case_entity
from app.services.correlation_engine import (
    CorrEvidenceRef,
    CorrNormalizedEvent,
    run_correlation_engine,
)
from app.services.detection_engine import (
    EngineAuthEvent,
    EngineEvidenceRef,
    run_detection_engine,
)
from app.services.log_processing_service import serialize_run
from app.utils.hashing import HASH_CHUNK_SIZE
from app.utils.storage import resolve_evidence_path
from app.utils.time_utils import ensure_utc

MAX_RAW_PREVIEW_BYTES = 128 * 1024  # 128 KB hard cap
MAX_CSV_ROWS_PER_PAGE = 50
MAX_JSON_ITEMS_PER_PAGE = 25
MAX_JSON_ITEM_CHARS = 4096
MAX_JSON_STRUCTURED_PARSE_BYTES = 5 * 1024 * 1024  # 5 MiB hard cap for structured JSON preview

ACCESS_CONTROL_NOTE = (
    "Stage 0/Phase 1/Phase 2 foundation build: case isolation is enforced by query scoping only. "
    "User authentication and role-based access control (RBAC) are not yet implemented."
)

HASH_CONTEXT_NOTE = (
    "Recorded SHA-256 is the baseline digest captured at upload time. Current integrity status and "
    "last_verified_at reflect only explicit integrity verification runs (Module 4) — not passive "
    "explorer browsing or file previews."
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


def _get_evidence_scoped(
    db: Session,
    evidence_id: str,
    *,
    case_id: str | None = None,
) -> Evidence:
    record = db.scalar(
        select(Evidence)
        .options(joinedload(Evidence.case))
        .where(Evidence.id == evidence_id)
    )
    if record is None:
        raise ResourceNotFoundError(f"Evidence record '{evidence_id}' was not found.")
    if case_id is not None and case_id.strip():
        if record.case_id != case_id.strip():
            raise ResourceNotFoundError(
                f"Evidence record '{evidence_id}' was not found in case '{case_id.strip()}'."
            )
    return record


def _build_explorer_list_item(
    db: Session,
    ev: Evidence,
) -> ExplorerEvidenceListItem:
    runs = db.scalars(
        select(LogProcessingRun)
        .where(LogProcessingRun.evidence_id == ev.id)
        .order_by(LogProcessingRun.started_at.desc())
    ).all()
    active_runs = [
        r
        for r in runs
        if not r.is_superseded
        and r.status
        in (
            ProcessingRunStatus.COMPLETED.value,
            ProcessingRunStatus.COMPLETED_WITH_ERRORS.value,
        )
    ]
    superseded_count = sum(1 for r in runs if r.is_superseded)
    latest_run = runs[0] if runs else None

    ne_counts = db.execute(
        select(
            func.count(NormalizedEvent.id).label("total"),
            func.coalesce(
                func.sum(case((NormalizedEvent.event_category == EventCategory.AUTH.value, 1), else_=0)),
                0,
            ).label("auth_cnt"),
            func.coalesce(
                func.sum(
                    case((NormalizedEvent.event_category == EventCategory.NON_AUTH.value, 1), else_=0)
                ),
                0,
            ).label("non_auth_cnt"),
            func.coalesce(
                func.sum(
                    case(
                        (
                            NormalizedEvent.duplicate_status == DuplicateClassification.CONFLICT.value,
                            1,
                        ),
                        else_=0,
                    )
                ),
                0,
            ).label("conflict_cnt"),
        )
        .select_from(NormalizedEvent)
        .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
        .where(
            NormalizedEvent.evidence_id == ev.id,
            LogProcessingRun.is_superseded.is_(False),
        )
    ).one()

    rejected_cnt = int(
        db.scalar(
            select(func.count(RejectedLogRecord.id))
            .select_from(RejectedLogRecord)
            .join(LogProcessingRun, RejectedLogRecord.ingestion_run_id == LogProcessingRun.id)
            .where(
                RejectedLogRecord.evidence_id == ev.id,
                LogProcessingRun.is_superseded.is_(False),
            )
        )
        or 0
    )

    checks_cnt = int(
        db.scalar(
            select(func.count(IntegrityCheckRecord.id)).where(
                IntegrityCheckRecord.evidence_id == ev.id
            )
        )
        or 0
    )

    case_obj: InvestigationCase | None = ev.case
    return ExplorerEvidenceListItem(
        id=ev.id,
        case_id=ev.case_id,
        case_title=case_obj.title if case_obj else None,
        case_status=case_obj.status if case_obj else None,
        original_filename=ev.original_filename,
        file_type=ev.file_type,  # type: ignore[arg-type]
        file_size=ev.file_size,
        sha256_hash=ev.sha256_hash,
        storage_reference=ev.storage_reference,
        integrity_status=ev.integrity_status,  # type: ignore[arg-type]
        uploaded_at=ev.uploaded_at,
        last_verified_at=ev.last_verified_at,
        is_processed=len(active_runs) > 0,
        latest_run_status=latest_run.status if latest_run else None,
        active_runs_count=len(active_runs),
        superseded_runs_count=superseded_count,
        normalized_events_count=int(ne_counts.total or 0),
        auth_events_count=int(ne_counts.auth_cnt or 0),
        non_auth_events_count=int(ne_counts.non_auth_cnt or 0),
        rejected_records_count=rejected_cnt,
        conflict_events_count=int(ne_counts.conflict_cnt or 0),
        integrity_checks_count=checks_cnt,
    )


def list_explorer_evidence(
    db: Session,
    *,
    case_id: str | None = None,
    file_type: str | None = None,
    integrity_status: str | None = None,
    processed_state: str = "all",
    search: str | None = None,
    sort_by: str = "uploaded_at",
    sort_order: str = "desc",
    page: int = 1,
    page_size: int = 20,
) -> ExplorerEvidenceListResponse:
    """List evidence artifacts with pagination, sorting, and cross-module status counts."""
    filters = []
    if case_id and case_id.strip():
        get_case_entity(db, case_id.strip())
        filters.append(Evidence.case_id == case_id.strip())
    if file_type and file_type != "all":
        filters.append(Evidence.file_type == file_type.lower())
    if integrity_status and integrity_status != "all":
        filters.append(Evidence.integrity_status == integrity_status.lower())
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                Evidence.original_filename.ilike(pattern),
                Evidence.sha256_hash.ilike(pattern),
                Evidence.id.ilike(pattern),
                Evidence.storage_reference.ilike(pattern),
            )
        )

    processed_subquery = select(LogProcessingRun.evidence_id).where(
        LogProcessingRun.is_superseded.is_(False),
        LogProcessingRun.status.in_(
            [
                ProcessingRunStatus.COMPLETED.value,
                ProcessingRunStatus.COMPLETED_WITH_ERRORS.value,
            ]
        ),
    )
    if processed_state == "processed":
        filters.append(Evidence.id.in_(processed_subquery))
    elif processed_state == "unprocessed":
        filters.append(Evidence.id.notin_(processed_subquery))

    sort_col_map = {
        "uploaded_at": Evidence.uploaded_at,
        "original_filename": func.lower(Evidence.original_filename),
        "file_size": Evidence.file_size,
        "integrity_status": Evidence.integrity_status,
    }
    sort_col = sort_col_map.get(sort_by, Evidence.uploaded_at)
    order_expr = sort_col.asc() if sort_order == "asc" else sort_col.desc()

    total_stmt = select(func.count(Evidence.id))
    query_stmt = (
        select(Evidence)
        .options(joinedload(Evidence.case))
        .order_by(order_expr, Evidence.id.asc())
        .limit(page_size)
        .offset((page - 1) * page_size)
    )
    if filters:
        total_stmt = total_stmt.where(*filters)
        query_stmt = query_stmt.where(*filters)

    total = int(db.scalar(total_stmt) or 0)
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    rows = db.scalars(query_stmt).unique().all()

    return ExplorerEvidenceListResponse(
        items=[_build_explorer_list_item(db, row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
        sort_by=sort_by,  # type: ignore[arg-type]
        sort_order=sort_order,  # type: ignore[arg-type]
    )


def get_explorer_evidence_detail(
    db: Session,
    *,
    evidence_id: str,
    case_id: str | None = None,
) -> ExplorerEvidenceDetailResponse:
    """Return a unified read-only dossier connecting Modules 1–7 for one evidence artifact."""
    ev = _get_evidence_scoped(db, evidence_id, case_id=case_id)
    item = _build_explorer_list_item(db, ev)
    case_entity = ev.case

    # Processing runs history
    run_rows = db.scalars(
        select(LogProcessingRun)
        .where(LogProcessingRun.evidence_id == ev.id)
        .order_by(LogProcessingRun.started_at.desc())
    ).all()
    runs_serialized: list[LogProcessingRunResponse] = [serialize_run(r) for r in run_rows]

    # Preserved integrity verification history (newest first, up to 20)
    hist_total = int(
        db.scalar(
            select(func.count(IntegrityCheckRecord.id)).where(
                IntegrityCheckRecord.evidence_id == ev.id
            )
        )
        or 0
    )
    hist_rows = db.scalars(
        select(IntegrityCheckRecord)
        .where(IntegrityCheckRecord.evidence_id == ev.id)
        .order_by(IntegrityCheckRecord.checked_at.desc())
        .limit(20)
    ).all()
    integrity_history = [
        IntegrityHistoryItemResponse(
            id=h.id,
            case_id=h.case_id,
            evidence_id=h.evidence_id,
            original_filename=h.original_filename,
            recorded_sha256=h.recorded_sha256,
            computed_sha256=h.computed_sha256,
            matches=h.matches,
            check_outcome=h.check_outcome,  # type: ignore[arg-type]
            trigger_source=h.trigger_source,  # type: ignore[arg-type]
            details=h.details,
            checked_at=h.checked_at,
        )
        for h in hist_rows
    ]

    # Timeline bounds scoped strictly to this evidence artifact
    tl_row = db.execute(
        select(
            func.count(NormalizedEvent.id).label("total"),
            func.min(NormalizedEvent.timestamp_utc).label("earliest"),
            func.max(NormalizedEvent.timestamp_utc).label("latest"),
            func.coalesce(
                func.sum(case((NormalizedEvent.event_category == EventCategory.AUTH.value, 1), else_=0)),
                0,
            ).label("auth_cnt"),
            func.coalesce(
                func.sum(
                    case((NormalizedEvent.event_category == EventCategory.NON_AUTH.value, 1), else_=0)
                ),
                0,
            ).label("non_auth_cnt"),
        )
        .select_from(NormalizedEvent)
        .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
        .where(
            NormalizedEvent.evidence_id == ev.id,
            NormalizedEvent.case_id == ev.case_id,
            LogProcessingRun.is_superseded.is_(False),
        )
    ).one()
    timeline_summary = ExplorerTimelineSummary(
        total_events=int(tl_row.total or 0),
        auth_events=int(tl_row.auth_cnt or 0),
        non_auth_events=int(tl_row.non_auth_cnt or 0),
        earliest_timestamp_utc=tl_row.earliest,
        latest_timestamp_utc=tl_row.latest,
    )

    # Reuse pure Module 6 & Module 7 engines over this case read-only, then filter to references citing ev.id
    case_event_rows = db.execute(
        select(NormalizedEvent, Evidence, LogProcessingRun)
        .join(Evidence, NormalizedEvent.evidence_id == Evidence.id)
        .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
        .where(
            NormalizedEvent.case_id == ev.case_id,
            LogProcessingRun.is_superseded.is_(False),
        )
    ).all()

    auth_engine_events: list[EngineAuthEvent] = []
    corr_events: list[CorrNormalizedEvent] = []
    for ne, ev_row, run_row in case_event_rows:
        warnings = _parse_warnings(ne.warnings_json)
        last_ver = (
            ensure_utc(ev_row.last_verified_at)
            if ev_row.last_verified_at is not None
            else None
        )
        corr_events.append(
            CorrNormalizedEvent(
                id=ne.id,
                ingestion_run_id=ne.ingestion_run_id,
                run_is_superseded=run_row.is_superseded,
                case_id=ne.case_id,
                external_case_id=ne.external_case_id,
                event_id=ne.event_id,
                timestamp_utc=ensure_utc(ne.timestamp_utc),
                raw_timestamp=ne.raw_timestamp,
                host=ne.host,
                account=ne.account,
                source_ip=ne.source_ip,
                action=ne.action,
                outcome=ne.outcome,
                event_type=ne.event_type,
                event_category=ne.event_category,
                resource=ne.resource,
                details=ne.details,
                record_origin=ne.record_origin,
                source_reference=ne.source_reference,
                duplicate_status=ne.duplicate_status,
                duplicate_of_event_id=ne.duplicate_of_event_id,
                canonical_fingerprint=ne.canonical_fingerprint,
                conflict_details=ne.conflict_details,
                warnings=warnings,
                created_at=ensure_utc(ne.created_at),
                evidence_sha256=ne.evidence_sha256,
                source_row_or_index=ne.source_row_or_index,
                record_index=ne.record_index,
                evidence=CorrEvidenceRef(
                    evidence_id=ev_row.id,
                    original_filename=ev_row.original_filename,
                    file_type=ev_row.file_type,
                    storage_reference=ev_row.storage_reference,
                    integrity_status=ev_row.integrity_status,
                    last_verified_at=last_ver,
                    current_recorded_sha256=ev_row.sha256_hash,
                ),
            )
        )
        if ne.event_category == EventCategory.AUTH.value:
            auth_engine_events.append(
                EngineAuthEvent(
                    id=ne.id,
                    ingestion_run_id=ne.ingestion_run_id,
                    run_is_superseded=run_row.is_superseded,
                    case_id=ne.case_id,
                    external_case_id=ne.external_case_id,
                    event_id=ne.event_id,
                    timestamp_utc=ensure_utc(ne.timestamp_utc),
                    raw_timestamp=ne.raw_timestamp,
                    host=ne.host,
                    account=ne.account,
                    source_ip=ne.source_ip,
                    action=ne.action,
                    outcome=ne.outcome,
                    event_type=ne.event_type,
                    event_category=ne.event_category,
                    resource=ne.resource,
                    details=ne.details,
                    record_origin=ne.record_origin,
                    source_reference=ne.source_reference,
                    duplicate_status=ne.duplicate_status,
                    duplicate_of_event_id=ne.duplicate_of_event_id,
                    canonical_fingerprint=ne.canonical_fingerprint,
                    conflict_details=ne.conflict_details,
                    warnings=warnings,
                    created_at=ensure_utc(ne.created_at),
                    evidence_sha256=ne.evidence_sha256,
                    source_row_or_index=ne.source_row_or_index,
                    record_index=ne.record_index,
                    evidence=EngineEvidenceRef(
                        evidence_id=ev_row.id,
                        original_filename=ev_row.original_filename,
                        file_type=ev_row.file_type,
                        storage_reference=ev_row.storage_reference,
                        integrity_status=ev_row.integrity_status,
                        last_verified_at=last_ver,
                        current_recorded_sha256=ev_row.sha256_hash,
                    ),
                )
            )

    all_findings, _ = run_detection_engine(
        case_id=ev.case_id,
        raw_events=auth_engine_events,
        thresholds=DetectionThresholds(),
    )
    linked_findings = [
        ExplorerDetectionRef(
            finding_id=f.finding_id,
            rule_id=f.rule_id,
            rule_name=f.rule_name,
            finding_type=f.finding_type,
            severity=f.severity,
            title=f.title,
            account=f.account,
            first_seen_utc=f.first_seen_utc,
            last_seen_utc=f.last_seen_utc,
            supporting_event_ids=list(f.supporting_event_ids),
        )
        for f in all_findings
        if any(src.evidence_id == ev.id for src in f.evidence_sources)
    ]

    all_links, all_groups, _, _, _ = run_correlation_engine(
        case_id=ev.case_id,
        raw_events=corr_events,
        detection_findings=all_findings,
        thresholds=CorrelationThresholds(),
    )
    linked_groups = [
        ExplorerCorrelationGroupRef(
            group_id=g.group_id,
            title=g.title,
            account=g.account,
            host=g.host,
            source_ip=g.source_ip,
            event_count=g.event_count,
            first_seen_utc=g.first_seen_utc,
            last_seen_utc=g.last_seen_utc,
            event_ids=list(g.event_ids),
        )
        for g in all_groups
        if any(src.evidence_id == ev.id for src in g.evidence_sources)
    ]
    matching_corr_links = [
        l for l in all_links if any(src.evidence_id == ev.id for src in l.evidence_sources)
    ]
    linked_corr_refs = [
        ExplorerCorrelationLinkRef(
            correlation_id=l.correlation_id,
            rule_id=l.rule_id,
            relationship_type=l.relationship_type,
            confidence_tier=l.confidence_tier,
            title=l.title,
            source_event_id=l.source_event.event_id,
            target_event_id=l.target_event.event_id if l.target_event else None,
        )
        for l in matching_corr_links[:25]
    ]

    # Artifact-scoped activity logs (read-only)
    act_rows = db.scalars(
        select(ActivityLog)
        .options(joinedload(ActivityLog.case), joinedload(ActivityLog.evidence))
        .where(ActivityLog.evidence_id == ev.id, ActivityLog.case_id == ev.case_id)
        .order_by(ActivityLog.created_at.desc())
        .limit(25)
    ).unique().all()
    recent_activities = [
        ActivityLogResponse(
            id=a.id,
            case_id=a.case_id,
            case_title=a.case.title if a.case else None,
            evidence_id=a.evidence_id,
            evidence_filename=a.evidence.original_filename if a.evidence else None,
            action=a.action,
            details=a.details,
            created_at=a.created_at,
        )
        for a in act_rows
    ]

    # Uncertainty notes
    uncertainty_notes: list[str] = []
    if ev.integrity_status in (IntegrityStatus.MISMATCH.value, IntegrityStatus.MISSING.value):
        uncertainty_notes.append(
            f"Current DB integrity status is '{ev.integrity_status}'. Review Module 4 verification history before relying on derived findings."
        )
    elif ev.integrity_status == IntegrityStatus.UNVERIFIED.value:
        uncertainty_notes.append(
            "Current DB integrity status is 'unverified'. Trigger an explicit integrity check in Module 4 when needed."
        )
    if not item.is_processed:
        uncertainty_notes.append(
            "This evidence artifact has not been processed into normalized events yet; Timeline, Detection, and Correlation links will remain empty until Log Processing completes."
        )
    if item.rejected_records_count > 0:
        uncertainty_notes.append(
            f"{item.rejected_records_count} record(s) from this artifact were rejected during validation and are excluded from Timeline/Detection/Correlation."
        )
    if item.conflict_events_count > 0:
        uncertainty_notes.append(
            f"{item.conflict_events_count} conflicting record(s) are preserved inside this artifact's active run."
        )
    if item.superseded_runs_count > 0:
        uncertainty_notes.append(
            f"{item.superseded_runs_count} superseded processing run(s) exist in history and are excluded from active counts."
        )

    return ExplorerEvidenceDetailResponse(
        evidence=item,
        case=ExplorerCaseContext(
            id=case_entity.id,
            title=case_entity.title,
            status=case_entity.status,
            description=case_entity.description,
            investigation_scope=case_entity.investigation_scope,
            source_information=case_entity.source_information,
        ),
        hash_context_note=HASH_CONTEXT_NOTE,
        access_control_note=ACCESS_CONTROL_NOTE,
        timeline_summary=timeline_summary,
        processing_runs=runs_serialized,
        integrity_history=integrity_history,
        integrity_history_total=hist_total,
        detection_findings=linked_findings,
        correlation_groups=linked_groups,
        correlation_links=linked_corr_refs,
        correlation_links_total=len(matching_corr_links),
        recent_activities=recent_activities,
        uncertainty_notes=uncertainty_notes,
    )


def _truncate_raw_utf8(
    head_bytes: bytes,
    *,
    truncated: bool,
    has_null_byte: bool = False,
) -> tuple[str, int, bool, str]:
    """Decode up to MAX_RAW_PREVIEW_BYTES safely as UTF-8 text without failing."""
    slice_bytes = head_bytes[:MAX_RAW_PREVIEW_BYTES]
    encoding = "utf-8"
    if has_null_byte or b"\x00" in slice_bytes:
        return (
            "[Binary/null bytes detected — raw text preview suppressed for safety.]",
            len(slice_bytes),
            truncated,
            "binary",
        )
    try:
        text = slice_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = slice_bytes.decode("utf-8", errors="replace")
        encoding = "utf-8 (with replacement characters)"
    return text, len(slice_bytes), truncated, encoding


def _format_byte_limit(limit_bytes: int) -> str:
    """Format a byte cap cleanly for human-readable warnings."""
    if limit_bytes % (1024 * 1024) == 0:
        return f"{limit_bytes // (1024 * 1024)} MB"
    if limit_bytes % 1024 == 0:
        return f"{limit_bytes // 1024} KB"
    return f"{limit_bytes} bytes"


def _scan_file_bounded(target_path) -> tuple[str, int, bytes, bool]:
    """Stream file SHA-256 in 64 KiB chunks while retaining at most 128 KB head bytes."""
    digest = hashlib.sha256()
    raw_head = bytearray()
    total_bytes = 0
    has_null_byte = False

    with target_path.open("rb") as handle:
        while chunk := handle.read(HASH_CHUNK_SIZE):
            digest.update(chunk)
            total_bytes += len(chunk)
            if not has_null_byte and b"\x00" in chunk:
                has_null_byte = True
            remaining = MAX_RAW_PREVIEW_BYTES - len(raw_head)
            if remaining > 0:
                raw_head.extend(chunk[:remaining])

    return digest.hexdigest(), total_bytes, bytes(raw_head), has_null_byte


def _summarize_json_item(item: Any) -> Any:
    """Keep individual JSON preview entries bounded to avoid huge browser payloads."""
    try:
        serialized = json.dumps(item, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(item)[:MAX_JSON_ITEM_CHARS]
    if len(serialized) <= MAX_JSON_ITEM_CHARS:
        return item
    return serialized[:MAX_JSON_ITEM_CHARS] + " … [item truncated for preview]"


def preview_evidence_content(
    db: Session,
    *,
    evidence_id: str,
    settings: Settings,
    mode: str = "auto",
    page: int = 1,
    page_size: int | None = None,
    case_id: str | None = None,
) -> ExplorerPreviewResponse:
    """Return a bounded, strictly read-only preview of stored CSV or JSON evidence.

    NEVER modifies original evidence bytes, NEVER updates `Evidence.integrity_status`
    or `last_verified_at`, and NEVER logs verification events.
    """
    ev = _get_evidence_scoped(db, evidence_id, case_id=case_id)

    effective_page_size = page_size
    if ev.file_type == "csv":
        effective_page_size = min(effective_page_size or MAX_CSV_ROWS_PER_PAGE, MAX_CSV_ROWS_PER_PAGE)
    else:
        effective_page_size = min(effective_page_size or MAX_JSON_ITEMS_PER_PAGE, MAX_JSON_ITEMS_PER_PAGE)

    if effective_page_size < 1:
        raise ValidationError("Parameter 'page_size' must be at least 1.")

    base_kwargs: dict[str, Any] = {
        "evidence_id": ev.id,
        "case_id": ev.case_id,
        "original_filename": ev.original_filename,
        "file_type": ev.file_type,
        "file_size": ev.file_size,
        "storage_reference": ev.storage_reference,
        "recorded_sha256": ev.sha256_hash,
        "db_integrity_status": ev.integrity_status,
        "db_last_verified_at": ev.last_verified_at,
        "max_raw_bytes": MAX_RAW_PREVIEW_BYTES,
        "page": page,
        "page_size": effective_page_size,
    }

    try:
        target_path = resolve_evidence_path(
            settings.evidence_storage_dir,
            ev.case_id,
            ev.id,
            ev.stored_filename,
        )
    except (StorageError, ValidationError):
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state="inaccessible",
            preview_mode="raw_text",
            hash_comparison_note=(
                "Preview path validation failed safely. Database integrity status was NOT modified."
            ),
            parse_warning="Stored evidence path could not be resolved safely inside the vault.",
        )

    if not target_path.exists():
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state="missing",
            preview_mode="raw_text",
            hash_comparison_note=(
                "Stored file is missing from vault storage. Preview did NOT modify database "
                "integrity status — run explicit integrity verification (Module 4) to record it."
            ),
            parse_warning="Evidence file is missing from vault storage.",
        )

    try:
        # Strictly binary read-only streaming pass (constant ~192 KiB memory)
        observed_sha, total_bytes, raw_head, has_null_byte = _scan_file_bounded(target_path)
    except OSError:
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state="inaccessible",
            preview_mode="raw_text",
            hash_comparison_note=(
                "Stored file exists but could not be read due to an OS/permission error. "
                "Database integrity status was NOT modified."
            ),
            parse_warning="Evidence file is currently inaccessible for reading.",
        )

    matches = observed_sha == ev.sha256_hash
    file_state = "available" if matches else "mismatch"

    if matches:
        hash_note = (
            "In-memory preview SHA-256 matches the recorded upload hash. This is a passive preview "
            "comparison only — it does NOT update Evidence.integrity_status or replace an explicit "
            "Module 4 integrity verification."
        )
    else:
        hash_note = (
            "WARNING: In-memory preview SHA-256 DOES NOT MATCH the recorded upload hash. Original "
            "file bytes may have changed. Database integrity status was NOT modified by this preview; "
            "run explicit verification in Module 4 to record an audit check."
        )

    raw_truncated = total_bytes > MAX_RAW_PREVIEW_BYTES
    raw_excerpt, raw_excerpt_bytes, raw_truncated, encoding = _truncate_raw_utf8(
        raw_head,
        truncated=raw_truncated,
        has_null_byte=has_null_byte,
    )

    if total_bytes == 0:
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state=file_state,
            observed_bytes_sha256=observed_sha,
            matches_recorded_sha256=matches,
            preview_mode="raw_text",
            hash_comparison_note=hash_note,
            encoding=encoding,
            raw_excerpt="",
            raw_excerpt_bytes=0,
            truncated=False,
            parse_warning="Evidence file is empty (0 bytes).",
        )

    if encoding == "binary":
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state=file_state,
            observed_bytes_sha256=observed_sha,
            matches_recorded_sha256=matches,
            preview_mode="raw_text",
            hash_comparison_note=hash_note,
            encoding=encoding,
            raw_excerpt=raw_excerpt,
            raw_excerpt_bytes=raw_excerpt_bytes,
            truncated=raw_truncated,
            parse_warning="Binary or null-byte content detected; structured preview disabled.",
        )

    if mode == "raw":
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state=file_state,
            observed_bytes_sha256=observed_sha,
            matches_recorded_sha256=matches,
            preview_mode="raw_text",
            hash_comparison_note=hash_note,
            encoding=encoding,
            raw_excerpt=raw_excerpt,
            raw_excerpt_bytes=raw_excerpt_bytes,
            truncated=raw_truncated,
        )

    if ev.file_type == "csv":
        columns: list[str] | None = None
        page_rows: list[list[str]] = []
        total_rows = 0
        ragged_count = 0
        start = (page - 1) * effective_page_size
        end = start + effective_page_size
        try:
            with target_path.open("rb") as handle:
                text_stream = io.TextIOWrapper(handle, encoding="utf-8-sig", newline="")
                reader = csv.reader(text_stream)
                for row in reader:
                    if columns is None:
                        columns = [str(c) for c in row]
                        continue
                    if len(row) != len(columns):
                        ragged_count += 1
                    if start <= total_rows < end:
                        page_rows.append([str(cell) for cell in row])
                    total_rows += 1
        except OSError:
            return ExplorerPreviewResponse(
                **base_kwargs,
                file_state="inaccessible",
                preview_mode="raw_text",
                hash_comparison_note=(
                    "Stored file became unreadable during CSV preview. "
                    "Database integrity status was NOT modified."
                ),
                parse_warning="Evidence file is currently inaccessible for reading.",
            )
        except UnicodeDecodeError:
            return ExplorerPreviewResponse(
                **base_kwargs,
                file_state=file_state,
                observed_bytes_sha256=observed_sha,
                matches_recorded_sha256=matches,
                preview_mode="raw_text",
                hash_comparison_note=hash_note,
                encoding=encoding,
                raw_excerpt=raw_excerpt,
                raw_excerpt_bytes=raw_excerpt_bytes,
                truncated=raw_truncated,
                parse_warning="File is not valid UTF-8 text; displaying bounded raw excerpt instead.",
            )
        except csv.Error as exc:
            return ExplorerPreviewResponse(
                **base_kwargs,
                file_state=file_state,
                observed_bytes_sha256=observed_sha,
                matches_recorded_sha256=matches,
                preview_mode="raw_text",
                hash_comparison_note=hash_note,
                encoding=encoding,
                raw_excerpt=raw_excerpt,
                raw_excerpt_bytes=raw_excerpt_bytes,
                truncated=raw_truncated,
                parse_warning=f"CSV could not be parsed cleanly ({exc}); showing bounded raw excerpt.",
            )

        if columns is None:
            return ExplorerPreviewResponse(
                **base_kwargs,
                file_state=file_state,
                observed_bytes_sha256=observed_sha,
                matches_recorded_sha256=matches,
                preview_mode="raw_text",
                hash_comparison_note=hash_note,
                encoding=encoding,
                raw_excerpt=raw_excerpt,
                raw_excerpt_bytes=raw_excerpt_bytes,
                truncated=raw_truncated,
                parse_warning="CSV file contains 0 rows.",
            )

        total_pages = math.ceil(total_rows / effective_page_size) if total_rows > 0 else 0
        warning = (
            f"{ragged_count} row(s) have a column count differing from the header ({len(columns)} columns)."
            if ragged_count > 0
            else None
        )

        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state=file_state,
            observed_bytes_sha256=observed_sha,
            matches_recorded_sha256=matches,
            preview_mode="csv_table",
            hash_comparison_note=hash_note,
            encoding=encoding,
            columns=columns,
            rows=page_rows,
            raw_excerpt=raw_excerpt,
            raw_excerpt_bytes=raw_excerpt_bytes,
            truncated=raw_truncated or (total_rows > effective_page_size),
            parse_warning=warning,
            total_rows_or_items=total_rows,
            total_pages=total_pages,
        )

    # JSON structured preview (bounded read + 25 items/page max)
    json_parse_cap = min(settings.max_upload_size_bytes, MAX_JSON_STRUCTURED_PARSE_BYTES)
    if total_bytes > json_parse_cap:
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state=file_state,
            observed_bytes_sha256=observed_sha,
            matches_recorded_sha256=matches,
            preview_mode="raw_text",
            hash_comparison_note=hash_note,
            encoding=encoding,
            raw_excerpt=raw_excerpt,
            raw_excerpt_bytes=raw_excerpt_bytes,
            truncated=True,
            parse_warning=(
                f"JSON file ({total_bytes} bytes) exceeds the structured preview limit of "
                f"{_format_byte_limit(json_parse_cap)}; displaying bounded 128 KB raw excerpt instead. "
                "Full-file SHA-256 was still computed incrementally."
            ),
        )

    try:
        with target_path.open("rb") as handle:
            bounded_json_bytes = handle.read(json_parse_cap + 1)
    except OSError:
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state="inaccessible",
            preview_mode="raw_text",
            hash_comparison_note=(
                "Stored file became unreadable during JSON preview. "
                "Database integrity status was NOT modified."
            ),
            parse_warning="Evidence file is currently inaccessible for reading.",
        )

    if len(bounded_json_bytes) > json_parse_cap:
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state=file_state,
            observed_bytes_sha256=observed_sha,
            matches_recorded_sha256=matches,
            preview_mode="raw_text",
            hash_comparison_note=hash_note,
            encoding=encoding,
            raw_excerpt=raw_excerpt,
            raw_excerpt_bytes=raw_excerpt_bytes,
            truncated=True,
            parse_warning=(
                f"JSON file grew beyond the structured preview limit of "
                f"{_format_byte_limit(json_parse_cap)} during read; displaying bounded 128 KB raw excerpt instead."
            ),
        )

    try:
        full_text = bounded_json_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state=file_state,
            observed_bytes_sha256=observed_sha,
            matches_recorded_sha256=matches,
            preview_mode="raw_text",
            hash_comparison_note=hash_note,
            encoding=encoding,
            raw_excerpt=raw_excerpt,
            raw_excerpt_bytes=raw_excerpt_bytes,
            truncated=raw_truncated,
            parse_warning="File is not valid UTF-8 text; displaying bounded raw excerpt instead.",
        )

    try:
        parsed = json.loads(full_text)
    except json.JSONDecodeError as exc:
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state=file_state,
            observed_bytes_sha256=observed_sha,
            matches_recorded_sha256=matches,
            preview_mode="raw_text",
            hash_comparison_note=hash_note,
            encoding=encoding,
            raw_excerpt=raw_excerpt,
            raw_excerpt_bytes=raw_excerpt_bytes,
            truncated=raw_truncated,
            parse_warning=(
                f"JSON is malformed or truncated at line {exc.lineno}, column {exc.colno}; "
                "displaying bounded raw excerpt instead."
            ),
        )
    except RecursionError:
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state=file_state,
            observed_bytes_sha256=observed_sha,
            matches_recorded_sha256=matches,
            preview_mode="raw_text",
            hash_comparison_note=hash_note,
            encoding=encoding,
            raw_excerpt=raw_excerpt,
            raw_excerpt_bytes=raw_excerpt_bytes,
            truncated=raw_truncated,
            parse_warning=(
                "JSON nesting depth exceeds safe parsing limits; displaying bounded raw excerpt instead."
            ),
        )

    if isinstance(parsed, dict) and isinstance(parsed.get("records"), list):
        records_list = parsed["records"]
        total_items = len(records_list)
        total_pages = math.ceil(total_items / effective_page_size) if total_items > 0 else 0
        start = (page - 1) * effective_page_size
        page_items = [_summarize_json_item(item) for item in records_list[start : start + effective_page_size]]
        meta_keys = [k for k in parsed.keys() if k != "records"]
        struct_note = (
            f"JSON wrapper object with records[] array ({total_items} item(s)); "
            f"top-level metadata keys: {', '.join(meta_keys) if meta_keys else 'none'}."
        )
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state=file_state,
            observed_bytes_sha256=observed_sha,
            matches_recorded_sha256=matches,
            preview_mode="json_records",
            hash_comparison_note=hash_note,
            encoding=encoding,
            json_items=page_items,
            json_structure_note=struct_note,
            raw_excerpt=raw_excerpt,
            raw_excerpt_bytes=raw_excerpt_bytes,
            truncated=raw_truncated or (total_items > effective_page_size),
            total_rows_or_items=total_items,
            total_pages=total_pages,
        )

    if isinstance(parsed, list):
        total_items = len(parsed)
        total_pages = math.ceil(total_items / effective_page_size) if total_items > 0 else 0
        start = (page - 1) * effective_page_size
        page_items = [_summarize_json_item(item) for item in parsed[start : start + effective_page_size]]
        return ExplorerPreviewResponse(
            **base_kwargs,
            file_state=file_state,
            observed_bytes_sha256=observed_sha,
            matches_recorded_sha256=matches,
            preview_mode="json_records",
            hash_comparison_note=hash_note,
            encoding=encoding,
            json_items=page_items,
            json_structure_note=f"Top-level JSON array containing {total_items} item(s).",
            raw_excerpt=raw_excerpt,
            raw_excerpt_bytes=raw_excerpt_bytes,
            truncated=raw_truncated or (total_items > effective_page_size),
            total_rows_or_items=total_items,
            total_pages=total_pages,
        )

    return ExplorerPreviewResponse(
        **base_kwargs,
        file_state=file_state,
        observed_bytes_sha256=observed_sha,
        matches_recorded_sha256=matches,
        preview_mode="json_object",
        hash_comparison_note=hash_note,
        encoding=encoding,
        json_items=[_summarize_json_item(parsed)],
        json_structure_note="Single top-level JSON object/value.",
        raw_excerpt=raw_excerpt,
        raw_excerpt_bytes=raw_excerpt_bytes,
        truncated=raw_truncated,
        total_rows_or_items=1,
        total_pages=1,
    )
