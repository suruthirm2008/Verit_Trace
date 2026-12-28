"""Service layer for explicit log parsing, normalization, validation, and duplicate classification."""

from __future__ import annotations

import json
import math
import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import ConflictError, ResourceNotFoundError
from app.models.case import CaseStatus, InvestigationCase
from app.models.evidence import Evidence, IntegrityStatus
from app.models.log_processing import (
    DuplicateClassification,
    EventCategory,
    LogProcessingRun,
    NormalizedEvent,
    ProcessingRunStatus,
    RejectedLogRecord,
)
from app.schemas.log_processing import (
    LogProcessingRunListResponse,
    LogProcessingRunResponse,
    NormalizedEventListResponse,
    NormalizedEventResponse,
    ProcessEvidenceResponse,
    ProcessingWarning,
    RejectedLogRecordListResponse,
    RejectedLogRecordResponse,
)
from app.services.activity_service import log_activity
from app.services.case_service import get_case_entity
from app.utils.hashing import compute_sha256_bytes
from app.utils.log_parser import LogParseError, parse_and_normalize_evidence
from app.utils.storage import resolve_evidence_path
from app.utils.time_utils import utc_now


def _loads_warnings(raw_json: str) -> list[ProcessingWarning]:
    try:
        items = json.loads(raw_json or "[]")
        if isinstance(items, list):
            return [
                ProcessingWarning(
                    code=str(item.get("code", "warning")),
                    message=str(item.get("message", "")),
                )
                for item in items
                if isinstance(item, dict)
            ]
    except json.JSONDecodeError:
        pass
    return []


def serialize_run(run: LogProcessingRun) -> LogProcessingRunResponse:
    return LogProcessingRunResponse(
        id=run.id,
        case_id=run.case_id,
        evidence_id=run.evidence_id,
        original_filename=run.original_filename,
        evidence_sha256=run.evidence_sha256,
        duplicate_scope=run.duplicate_scope,
        status=run.status,  # type: ignore[arg-type]
        is_superseded=run.is_superseded,
        superseded_by_run_id=run.superseded_by_run_id,
        superseded_at=run.superseded_at,
        detected_schema=run.detected_schema,
        external_case_id=run.external_case_id,
        external_case_title=run.external_case_title,
        total_records=run.total_records,
        auth_accepted_count=run.auth_accepted_count,
        non_auth_count=run.non_auth_count,
        rejected_count=run.rejected_count,
        unique_count=run.unique_count,
        exact_duplicate_count=run.exact_duplicate_count,
        equivalent_duplicate_count=run.equivalent_duplicate_count,
        conflict_count=run.conflict_count,
        warning_count=run.warning_count,
        warnings=_loads_warnings(run.warnings_json),
        error_summary=run.error_summary,
        started_at=run.started_at,
        completed_at=run.completed_at,
    )


def serialize_event(event: NormalizedEvent) -> NormalizedEventResponse:
    return NormalizedEventResponse(
        id=event.id,
        ingestion_run_id=event.ingestion_run_id,
        case_id=event.case_id,
        evidence_id=event.evidence_id,
        original_filename=event.original_filename,
        evidence_sha256=event.evidence_sha256,
        source_row_or_index=event.source_row_or_index,
        record_index=event.record_index,
        external_case_id=event.external_case_id,
        event_id=event.event_id,
        timestamp_utc=event.timestamp_utc,
        raw_timestamp=event.raw_timestamp,
        host=event.host,
        account=event.account,
        source_ip=event.source_ip,
        action=event.action,
        outcome=event.outcome,
        event_type=event.event_type,
        event_category=event.event_category,  # type: ignore[arg-type]
        resource=event.resource,
        details=event.details,
        record_origin=event.record_origin,
        source_reference=event.source_reference,
        duplicate_status=event.duplicate_status,  # type: ignore[arg-type]
        duplicate_of_event_id=event.duplicate_of_event_id,
        canonical_fingerprint=event.canonical_fingerprint,
        conflict_details=event.conflict_details,
        warnings=_loads_warnings(event.warnings_json),
        created_at=event.created_at,
    )


def serialize_rejected(record: RejectedLogRecord) -> RejectedLogRecordResponse:
    try:
        codes = json.loads(record.error_codes_json or "[]")
    except json.JSONDecodeError:
        codes = []
    try:
        messages = json.loads(record.error_messages_json or "[]")
    except json.JSONDecodeError:
        messages = []
    try:
        raw_obj = json.loads(record.raw_record_json or "{}")
    except json.JSONDecodeError:
        raw_obj = {}

    return RejectedLogRecordResponse(
        id=record.id,
        ingestion_run_id=record.ingestion_run_id,
        case_id=record.case_id,
        evidence_id=record.evidence_id,
        original_filename=record.original_filename,
        evidence_sha256=record.evidence_sha256,
        source_row_or_index=record.source_row_or_index,
        record_index=record.record_index,
        raw_event_id=record.raw_event_id,
        error_codes=[str(c) for c in codes] if isinstance(codes, list) else [],
        error_messages=[str(m) for m in messages] if isinstance(messages, list) else [],
        raw_record=raw_obj,
        created_at=record.created_at,
    )


def _get_evidence_or_404(db: Session, evidence_id: str) -> Evidence:
    record = db.get(Evidence, evidence_id)
    if record is None:
        raise ResourceNotFoundError(f"Evidence record '{evidence_id}' was not found.")
    return record


def process_evidence_logs(
    db: Session,
    *,
    evidence_id: str,
    settings: Settings,
) -> ProcessEvidenceResponse:
    """Parse, validate, normalize, and classify logs from a stored evidence file.

    Enforces the Phase 1 integrity policy without mutating existing Stage 0
    evidence fields or stored original bytes.
    """
    evidence = _get_evidence_or_404(db, evidence_id)

    # Archived-case gate — no new runs, normalized events, rejected rows, or activity logs
    case = db.get(InvestigationCase, evidence.case_id)
    if case is not None and case.status == CaseStatus.ARCHIVED.value:
        raise ConflictError(
            "Processing blocked: cannot process or reprocess evidence in an archived case. "
            "Existing normalized events, analysis, and integrity verification remain available."
        )

    # Integrity gate — never alters Evidence.integrity_status
    if evidence.integrity_status == IntegrityStatus.MISMATCH.value:
        raise ConflictError(
            "Processing blocked: evidence integrity status is 'mismatch'. "
            "Stored file bytes do not match the recorded SHA-256 digest."
        )
    if evidence.integrity_status == IntegrityStatus.MISSING.value:
        raise ConflictError(
            "Processing blocked: evidence integrity status is 'missing'. "
            "The stored file is not available in the vault."
        )
    if evidence.integrity_status != IntegrityStatus.VERIFIED.value:
        raise ConflictError(
            f"Processing blocked: evidence integrity status is '{evidence.integrity_status}'. "
            "Verify evidence integrity before log processing."
        )

    target_path = resolve_evidence_path(
        settings.evidence_storage_dir,
        evidence.case_id,
        evidence.id,
        evidence.stored_filename,
    )
    if not target_path.is_file():
        raise ConflictError(
            "Processing blocked: stored evidence file is missing from vault storage. "
            "Run evidence integrity verification to inspect status."
        )

    raw_bytes = target_path.read_bytes()
    actual_sha256 = compute_sha256_bytes(raw_bytes)
    if actual_sha256 != evidence.sha256_hash:
        raise ConflictError(
            "Processing blocked: stored file SHA-256 hash no longer matches the recorded digest. "
            "Run integrity verification before processing."
        )

    started_at = utc_now()
    run_id = str(uuid.uuid4())

    try:
        result = parse_and_normalize_evidence(
            raw_bytes,
            file_type=evidence.file_type,
            authoritative_case_id=evidence.case_id,
        )
    except LogParseError as exc:
        completed_at = utc_now()
        failed_run = LogProcessingRun(
            id=run_id,
            case_id=evidence.case_id,
            evidence_id=evidence.id,
            original_filename=evidence.original_filename,
            evidence_sha256=evidence.sha256_hash,
            duplicate_scope="within_evidence",
            status=ProcessingRunStatus.FAILED.value,
            is_superseded=False,
            detected_schema="unknown",
            total_records=0,
            auth_accepted_count=0,
            non_auth_count=0,
            rejected_count=0,
            unique_count=0,
            exact_duplicate_count=0,
            equivalent_duplicate_count=0,
            conflict_count=0,
            warning_count=0,
            warnings_json="[]",
            error_summary=f"[{exc.error_code}] {exc.message}",
            started_at=started_at,
            completed_at=completed_at,
        )
        db.add(failed_run)
        db.flush()
        log_activity(
            db,
            case_id=evidence.case_id,
            evidence_id=evidence.id,
            action="logs.process_failed",
            details=(
                f"Log processing failed for '{evidence.original_filename}': "
                f"[{exc.error_code}] {exc.message}"
            ),
        )
        db.commit()
        db.refresh(failed_run)
        return ProcessEvidenceResponse(
            run=serialize_run(failed_run),
            message=exc.message,
        )

    completed_at = utc_now()
    auth_count = sum(
        1 for ev in result.accepted_events if ev.event_category == EventCategory.AUTH.value
    )
    non_auth_count = sum(
        1 for ev in result.accepted_events if ev.event_category == EventCategory.NON_AUTH.value
    )
    rejected_count = len(result.rejected_records)
    unique_count = sum(
        1 for ev in result.accepted_events if ev.duplicate_status == DuplicateClassification.UNIQUE.value
    )
    exact_dup_count = sum(
        1
        for ev in result.accepted_events
        if ev.duplicate_status == DuplicateClassification.EXACT_DUPLICATE.value
    )
    equiv_dup_count = sum(
        1
        for ev in result.accepted_events
        if ev.duplicate_status == DuplicateClassification.EQUIVALENT_DUPLICATE.value
    )
    conflict_count = sum(
        1 for ev in result.accepted_events if ev.duplicate_status == DuplicateClassification.CONFLICT.value
    )

    run_warnings = [{"code": w.code, "message": w.message} for w in result.warnings]
    record_warnings_total = sum(len(ev.warnings) for ev in result.accepted_events)
    total_warning_count = len(run_warnings) + record_warnings_total

    run_status = (
        ProcessingRunStatus.COMPLETED_WITH_ERRORS.value
        if rejected_count > 0
        else ProcessingRunStatus.COMPLETED.value
    )

    # Mark prior completed runs for this evidence item as superseded without deleting history
    prior_runs = db.scalars(
        select(LogProcessingRun).where(
            LogProcessingRun.evidence_id == evidence.id,
            LogProcessingRun.is_superseded.is_(False),
            LogProcessingRun.status.in_(
                [
                    ProcessingRunStatus.COMPLETED.value,
                    ProcessingRunStatus.COMPLETED_WITH_ERRORS.value,
                ]
            ),
        )
    ).all()
    for old_run in prior_runs:
        old_run.is_superseded = True
        old_run.superseded_by_run_id = run_id
        old_run.superseded_at = completed_at

    run = LogProcessingRun(
        id=run_id,
        case_id=evidence.case_id,
        evidence_id=evidence.id,
        original_filename=evidence.original_filename,
        evidence_sha256=evidence.sha256_hash,
        duplicate_scope="within_evidence",
        status=run_status,
        is_superseded=False,
        detected_schema=result.detected_schema,
        external_case_id=result.external_case_id,
        external_case_title=result.external_case_title,
        total_records=result.total_records,
        auth_accepted_count=auth_count,
        non_auth_count=non_auth_count,
        rejected_count=rejected_count,
        unique_count=unique_count,
        exact_duplicate_count=exact_dup_count,
        equivalent_duplicate_count=equiv_dup_count,
        conflict_count=conflict_count,
        warning_count=total_warning_count,
        warnings_json=json.dumps(run_warnings, ensure_ascii=False),
        error_summary=(
            f"{rejected_count} record(s) rejected during validation."
            if rejected_count > 0
            else None
        ),
        started_at=started_at,
        completed_at=completed_at,
    )
    db.add(run)
    db.flush()

    for ev in result.accepted_events:
        db.add(
            NormalizedEvent(
                id=ev.id,
                ingestion_run_id=run.id,
                case_id=evidence.case_id,
                evidence_id=evidence.id,
                original_filename=evidence.original_filename,
                evidence_sha256=evidence.sha256_hash,
                source_row_or_index=ev.source_row_or_index,
                record_index=ev.record_index,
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
                event_category=ev.event_category,
                resource=ev.resource,
                details=ev.details,
                record_origin=ev.record_origin,
                source_reference=ev.source_reference,
                duplicate_status=ev.duplicate_status,
                duplicate_of_event_id=ev.duplicate_of_event_id,
                canonical_fingerprint=ev.canonical_fingerprint,
                conflict_details=ev.conflict_details,
                warnings_json=json.dumps(
                    [{"code": w.code, "message": w.message} for w in ev.warnings],
                    ensure_ascii=False,
                ),
                created_at=completed_at,
            )
        )

    for rej in result.rejected_records:
        db.add(
            RejectedLogRecord(
                ingestion_run_id=run.id,
                case_id=evidence.case_id,
                evidence_id=evidence.id,
                original_filename=evidence.original_filename,
                evidence_sha256=evidence.sha256_hash,
                source_row_or_index=rej.source_row_or_index,
                record_index=rej.record_index,
                raw_event_id=rej.raw_event_id,
                error_codes_json=json.dumps(rej.error_codes, ensure_ascii=False),
                error_messages_json=json.dumps(rej.error_messages, ensure_ascii=False),
                raw_record_json=json.dumps(rej.raw_record, ensure_ascii=False, default=str),
                created_at=completed_at,
            )
        )

    log_activity(
        db,
        case_id=evidence.case_id,
        evidence_id=evidence.id,
        action="logs.processed",
        details=(
            f"Processed '{evidence.original_filename}': {result.total_records} total, "
            f"{auth_count} auth, {non_auth_count} non-auth, {rejected_count} rejected, "
            f"{conflict_count} conflict(s)."
        ),
    )

    db.commit()
    db.refresh(run)

    message = (
        f"Processed {result.total_records} record(s): {auth_count} auth, "
        f"{non_auth_count} non-auth, {rejected_count} rejected, {conflict_count} conflict(s)."
    )
    return ProcessEvidenceResponse(run=serialize_run(run), message=message)


def list_case_runs(
    db: Session,
    *,
    case_id: str,
    include_superseded: bool = True,
) -> LogProcessingRunListResponse:
    get_case_entity(db, case_id)
    stmt = (
        select(LogProcessingRun)
        .where(LogProcessingRun.case_id == case_id)
        .order_by(LogProcessingRun.started_at.desc())
    )
    if not include_superseded:
        stmt = stmt.where(LogProcessingRun.is_superseded.is_(False))
    rows = db.scalars(stmt).all()
    return LogProcessingRunListResponse(
        items=[serialize_run(r) for r in rows],
        total=len(rows),
    )


def list_evidence_runs(
    db: Session,
    *,
    evidence_id: str,
    include_superseded: bool = True,
) -> LogProcessingRunListResponse:
    _get_evidence_or_404(db, evidence_id)
    stmt = (
        select(LogProcessingRun)
        .where(LogProcessingRun.evidence_id == evidence_id)
        .order_by(LogProcessingRun.started_at.desc())
    )
    if not include_superseded:
        stmt = stmt.where(LogProcessingRun.is_superseded.is_(False))
    rows = db.scalars(stmt).all()
    return LogProcessingRunListResponse(
        items=[serialize_run(r) for r in rows],
        total=len(rows),
    )


def list_case_events(
    db: Session,
    *,
    case_id: str,
    evidence_id: str | None = None,
    run_id: str | None = None,
    event_category: str | None = None,
    outcome: str | None = None,
    duplicate_status: str | None = None,
    search: str | None = None,
    include_superseded: bool = False,
    page: int = 1,
    page_size: int = 50,
) -> NormalizedEventListResponse:
    get_case_entity(db, case_id)

    filters = [NormalizedEvent.case_id == case_id]
    if evidence_id:
        filters.append(NormalizedEvent.evidence_id == evidence_id)
    if run_id:
        filters.append(NormalizedEvent.ingestion_run_id == run_id)
    elif not include_superseded:
        filters.append(LogProcessingRun.is_superseded.is_(False))

    if event_category and event_category != "all":
        filters.append(NormalizedEvent.event_category == event_category)
    if outcome and outcome != "all":
        filters.append(NormalizedEvent.outcome == outcome)
    if duplicate_status and duplicate_status != "all":
        filters.append(NormalizedEvent.duplicate_status == duplicate_status)
    if search:
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                NormalizedEvent.event_id.ilike(pattern),
                NormalizedEvent.account.ilike(pattern),
                NormalizedEvent.host.ilike(pattern),
                NormalizedEvent.source_ip.ilike(pattern),
                NormalizedEvent.action.ilike(pattern),
                NormalizedEvent.resource.ilike(pattern),
                NormalizedEvent.details.ilike(pattern),
            )
        )

    base_from = (
        select(NormalizedEvent)
        .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
        .where(*filters)
    )
    total = (
        db.scalar(
            select(func.count(NormalizedEvent.id))
            .select_from(NormalizedEvent)
            .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
            .where(*filters)
        )
        or 0
    )
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = db.scalars(
        base_from.order_by(
            NormalizedEvent.timestamp_utc.asc(),
            NormalizedEvent.record_index.asc(),
        )
        .limit(page_size)
        .offset(offset)
    ).all()

    return NormalizedEventListResponse(
        items=[serialize_event(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def list_case_rejected(
    db: Session,
    *,
    case_id: str,
    evidence_id: str | None = None,
    run_id: str | None = None,
    search: str | None = None,
    include_superseded: bool = False,
    page: int = 1,
    page_size: int = 50,
) -> RejectedLogRecordListResponse:
    get_case_entity(db, case_id)

    filters = [RejectedLogRecord.case_id == case_id]
    if evidence_id:
        filters.append(RejectedLogRecord.evidence_id == evidence_id)
    if run_id:
        filters.append(RejectedLogRecord.ingestion_run_id == run_id)
    elif not include_superseded:
        filters.append(LogProcessingRun.is_superseded.is_(False))

    if search:
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                RejectedLogRecord.raw_event_id.ilike(pattern),
                RejectedLogRecord.error_codes_json.ilike(pattern),
                RejectedLogRecord.error_messages_json.ilike(pattern),
                RejectedLogRecord.source_row_or_index.ilike(pattern),
            )
        )

    total = (
        db.scalar(
            select(func.count(RejectedLogRecord.id))
            .select_from(RejectedLogRecord)
            .join(LogProcessingRun, RejectedLogRecord.ingestion_run_id == LogProcessingRun.id)
            .where(*filters)
        )
        or 0
    )
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = db.scalars(
        select(RejectedLogRecord)
        .join(LogProcessingRun, RejectedLogRecord.ingestion_run_id == LogProcessingRun.id)
        .where(*filters)
        .order_by(
            RejectedLogRecord.created_at.desc(),
            RejectedLogRecord.record_index.asc(),
        )
        .limit(page_size)
        .offset(offset)
    ).all()

    return RejectedLogRecordListResponse(
        items=[serialize_rejected(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def list_case_conflicts(
    db: Session,
    *,
    case_id: str,
    evidence_id: str | None = None,
    run_id: str | None = None,
    duplicate_status: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> NormalizedEventListResponse:
    """List duplicate and conflict records (plus baseline rows referenced by conflicts)."""
    get_case_entity(db, case_id)

    filters = [NormalizedEvent.case_id == case_id]
    if evidence_id:
        filters.append(NormalizedEvent.evidence_id == evidence_id)
    if run_id:
        filters.append(NormalizedEvent.ingestion_run_id == run_id)
    else:
        filters.append(LogProcessingRun.is_superseded.is_(False))

    if duplicate_status and duplicate_status != "all":
        filters.append(NormalizedEvent.duplicate_status == duplicate_status)
    else:
        filters.append(
            NormalizedEvent.duplicate_status.in_(
                [
                    DuplicateClassification.EXACT_DUPLICATE.value,
                    DuplicateClassification.EQUIVALENT_DUPLICATE.value,
                    DuplicateClassification.CONFLICT.value,
                ]
            )
        )

    total = (
        db.scalar(
            select(func.count(NormalizedEvent.id))
            .select_from(NormalizedEvent)
            .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
            .where(*filters)
        )
        or 0
    )
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = db.scalars(
        select(NormalizedEvent)
        .join(LogProcessingRun, NormalizedEvent.ingestion_run_id == LogProcessingRun.id)
        .where(*filters)
        .order_by(
            NormalizedEvent.record_index.asc(),
            NormalizedEvent.timestamp_utc.asc(),
        )
        .limit(page_size)
        .offset(offset)
    ).all()

    return NormalizedEventListResponse(
        items=[serialize_event(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )
