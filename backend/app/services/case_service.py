"""Service layer for investigation case management (Stage 0 + Phase 1 Person 1)."""

from __future__ import annotations

import math

from sqlalchemy import case as sql_case, func, or_, select
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, ResourceNotFoundError
from app.models.activity_log import ActivityLog
from app.models.case import CaseStatus, InvestigationCase
from app.models.evidence import Evidence, EvidenceFileType, IntegrityStatus
from app.schemas.case import (
    CaseCreateRequest,
    CaseEvidenceSummary,
    CaseListResponse,
    CaseRecentActivity,
    CaseResponse,
    CaseSortByLiteral,
    CaseUpdateRequest,
    SortOrderLiteral,
)
from app.services.activity_service import log_activity
from app.utils.time_utils import utc_now


def _get_evidence_summaries(
    db: Session,
    case_ids: list[str],
) -> dict[str, CaseEvidenceSummary]:
    """Compute per-case total, format, and integrity counts in one grouped SQL query."""
    if not case_ids:
        return {}

    stmt = (
        select(
            Evidence.case_id,
            func.count(Evidence.id).label("total"),
            func.sum(sql_case((Evidence.file_type == EvidenceFileType.CSV.value, 1), else_=0)).label("csv"),
            func.sum(sql_case((Evidence.file_type == EvidenceFileType.JSON.value, 1), else_=0)).label("json_count"),
            func.sum(sql_case((Evidence.integrity_status == IntegrityStatus.VERIFIED.value, 1), else_=0)).label("verified"),
            func.sum(sql_case((Evidence.integrity_status == IntegrityStatus.MISMATCH.value, 1), else_=0)).label("mismatch"),
            func.sum(sql_case((Evidence.integrity_status == IntegrityStatus.MISSING.value, 1), else_=0)).label("missing"),
            func.sum(sql_case((Evidence.integrity_status == IntegrityStatus.UNVERIFIED.value, 1), else_=0)).label("unverified"),
        )
        .where(Evidence.case_id.in_(case_ids))
        .group_by(Evidence.case_id)
    )

    summaries: dict[str, CaseEvidenceSummary] = {}
    for row in db.execute(stmt).all():
        summaries[row.case_id] = CaseEvidenceSummary(
            total=int(row.total or 0),
            csv=int(row.csv or 0),
            json=int(row.json_count or 0),
            verified=int(row.verified or 0),
            mismatch=int(row.mismatch or 0),
            missing=int(row.missing or 0),
            unverified=int(row.unverified or 0),
        )
    return summaries


def _get_latest_activities(
    db: Session,
    case_ids: list[str],
) -> dict[str, CaseRecentActivity]:
    """Fetch the single most recent ActivityLog entry per case using a window query."""
    if not case_ids:
        return {}

    ranked = (
        select(
            ActivityLog.id,
            ActivityLog.case_id,
            ActivityLog.action,
            ActivityLog.details,
            ActivityLog.created_at,
            func.row_number()
            .over(
                partition_by=ActivityLog.case_id,
                order_by=(ActivityLog.created_at.desc(), ActivityLog.id.desc()),
            )
            .label("rn"),
        )
        .where(ActivityLog.case_id.in_(case_ids))
        .subquery()
    )

    stmt = select(
        ranked.c.id,
        ranked.c.case_id,
        ranked.c.action,
        ranked.c.details,
        ranked.c.created_at,
    ).where(ranked.c.rn == 1)

    latest: dict[str, CaseRecentActivity] = {}
    for row in db.execute(stmt).all():
        latest[row.case_id] = CaseRecentActivity(
            id=row.id,
            action=row.action,
            details=row.details,
            created_at=row.created_at,
        )
    return latest


def serialize_case(
    case: InvestigationCase,
    evidence_summary: CaseEvidenceSummary | None = None,
    latest_activity: CaseRecentActivity | None = None,
) -> CaseResponse:
    """Convert an InvestigationCase ORM instance to a CaseResponse schema."""
    summary = evidence_summary or CaseEvidenceSummary()
    return CaseResponse(
        id=case.id,
        title=case.title,
        description=case.description,
        investigation_scope=case.investigation_scope,
        source_information=case.source_information,
        status=case.status,  # type: ignore[arg-type]
        evidence_count=summary.total,
        evidence_summary=summary,
        latest_activity=latest_activity,
        created_at=case.created_at,
        updated_at=case.updated_at,
    )


def _hydrate_case(db: Session, case: InvestigationCase) -> CaseResponse:
    """Attach live evidence summary and latest activity for a single case."""
    summary = _get_evidence_summaries(db, [case.id]).get(case.id)
    latest = _get_latest_activities(db, [case.id]).get(case.id)
    return serialize_case(case, evidence_summary=summary, latest_activity=latest)


def get_case_entity(db: Session, case_id: str) -> InvestigationCase:
    """Fetch a raw InvestigationCase entity or raise 404."""
    case = db.get(InvestigationCase, case_id)
    if case is None:
        raise ResourceNotFoundError(f"Investigation case '{case_id}' was not found.")
    return case


def create_case(db: Session, payload: CaseCreateRequest) -> CaseResponse:
    """Create a new investigation case and log the action atomically."""
    now = utc_now()
    case = InvestigationCase(
        title=payload.title,
        description=payload.description,
        investigation_scope=payload.investigation_scope,
        source_information=payload.source_information,
        status=CaseStatus.ACTIVE.value,
        created_at=now,
        updated_at=now,
    )
    db.add(case)
    db.flush()

    log_activity(
        db,
        case_id=case.id,
        action="case.created",
        details=f"Created investigation case '{case.title}' with status 'active'.",
    )

    db.commit()
    db.refresh(case)
    return _hydrate_case(db, case)


def list_cases(
    db: Session,
    *,
    search: str | None = None,
    status: str | None = None,
    sort_by: CaseSortByLiteral = "updated_at",
    sort_order: SortOrderLiteral = "desc",
    page: int | None = None,
    page_size: int | None = None,
    limit: int = 100,
    offset: int = 0,
) -> CaseListResponse:
    """List investigation cases with search, status filter, sorting, and pagination.

    Supports both page/page_size and legacy limit/offset pagination parameters
    for backward compatibility.
    """
    filters = []
    if status and status != "all":
        filters.append(InvestigationCase.status == status)
    if search:
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                InvestigationCase.title.ilike(pattern),
                InvestigationCase.description.ilike(pattern),
                InvestigationCase.investigation_scope.ilike(pattern),
                InvestigationCase.source_information.ilike(pattern),
                InvestigationCase.id.ilike(pattern),
            )
        )

    if page is not None or page_size is not None:
        effective_size = page_size if page_size is not None else 10
        effective_page = page if page is not None else 1
        effective_limit = effective_size
        effective_offset = (effective_page - 1) * effective_size
    else:
        effective_limit = limit
        effective_offset = offset
        effective_size = limit
        effective_page = (offset // limit) + 1 if limit > 0 else 1

    total_stmt = select(func.count(InvestigationCase.id))
    if filters:
        total_stmt = total_stmt.where(*filters)
    total = db.scalar(total_stmt) or 0
    total_pages = math.ceil(total / effective_size) if total > 0 and effective_size > 0 else 0

    is_asc = sort_order == "asc"

    if sort_by == "evidence_count":
        counts_subq = (
            select(
                Evidence.case_id.label("case_id"),
                func.count(Evidence.id).label("ev_count"),
            )
            .group_by(Evidence.case_id)
            .subquery()
        )
        ev_count_expr = func.coalesce(counts_subq.c.ev_count, 0)
        order_primary = ev_count_expr.asc() if is_asc else ev_count_expr.desc()
        query_stmt = (
            select(InvestigationCase)
            .outerjoin(counts_subq, InvestigationCase.id == counts_subq.c.case_id)
        )
    else:
        column_map = {
            "updated_at": InvestigationCase.updated_at,
            "created_at": InvestigationCase.created_at,
            "title": func.lower(InvestigationCase.title),
            "status": InvestigationCase.status,
        }
        sort_col = column_map[sort_by]
        order_primary = sort_col.asc() if is_asc else sort_col.desc()
        query_stmt = select(InvestigationCase)

    if filters:
        query_stmt = query_stmt.where(*filters)

    tie_breaker = InvestigationCase.id.asc() if is_asc else InvestigationCase.id.desc()
    secondary_time = (
        InvestigationCase.updated_at.asc() if is_asc else InvestigationCase.updated_at.desc()
    )
    query_stmt = (
        query_stmt.order_by(order_primary, secondary_time, tie_breaker)
        .limit(effective_limit)
        .offset(effective_offset)
    )

    cases = db.scalars(query_stmt).all()
    case_ids = [c.id for c in cases]
    summaries = _get_evidence_summaries(db, case_ids)
    latest_activities = _get_latest_activities(db, case_ids)

    return CaseListResponse(
        items=[
            serialize_case(
                c,
                evidence_summary=summaries.get(c.id),
                latest_activity=latest_activities.get(c.id),
            )
            for c in cases
        ],
        total=total,
        page=effective_page,
        page_size=effective_size,
        total_pages=total_pages,
        sort_by=sort_by,
        sort_order=sort_order,
    )


def get_case(db: Session, case_id: str) -> CaseResponse:
    """Fetch a single investigation case with evidence summary and latest activity."""
    case = get_case_entity(db, case_id)
    return _hydrate_case(db, case)


def update_case(
    db: Session,
    case_id: str,
    payload: CaseUpdateRequest,
) -> CaseResponse:
    """Update editable fields on an existing investigation case."""
    case = get_case_entity(db, case_id)
    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        return _hydrate_case(db, case)

    changed_fields: list[str] = []
    previous_status = case.status

    for field, value in updates.items():
        if value is not None and getattr(case, field) != value:
            setattr(case, field, value)
            changed_fields.append(field)

    if changed_fields:
        case.updated_at = utc_now()
        action = "case.updated"
        if "status" in changed_fields and case.status != previous_status:
            action = "case.status_changed"
            details = (
                f"Updated case '{case.title}' ({', '.join(changed_fields)}); "
                f"status changed from '{previous_status}' to '{case.status}'."
            )
        else:
            details = f"Updated case '{case.title}' fields: {', '.join(changed_fields)}."

        log_activity(
            db,
            case_id=case.id,
            action=action,
            details=details,
        )
        db.commit()
        db.refresh(case)

    return _hydrate_case(db, case)


def archive_case(db: Session, case_id: str) -> CaseResponse:
    """Archive a case while preserving all linked evidence records."""
    case = get_case_entity(db, case_id)
    if case.status == CaseStatus.ARCHIVED.value:
        raise ConflictError(f"Investigation case '{case.title}' is already archived.")

    previous_status = case.status
    case.status = CaseStatus.ARCHIVED.value
    case.updated_at = utc_now()

    evidence_count = (
        db.scalar(select(func.count(Evidence.id)).where(Evidence.case_id == case.id))
        or 0
    )

    log_activity(
        db,
        case_id=case.id,
        action="case.archived",
        details=(
            f"Archived case '{case.title}' (previous status: '{previous_status}'). "
            f"Preserved {evidence_count} linked evidence record(s)."
        ),
    )

    db.commit()
    db.refresh(case)
    return _hydrate_case(db, case)
