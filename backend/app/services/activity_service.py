"""Service layer for recording and querying real application activity logs."""

from __future__ import annotations

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.models.activity_log import ActivityLog
from app.schemas.activity import ActivityLogListResponse, ActivityLogResponse


def log_activity(
    db: Session,
    *,
    action: str,
    details: str,
    case_id: str | None = None,
    evidence_id: str | None = None,
    commit: bool = False,
) -> ActivityLog:
    """Record an authentic Stage 0 application action in SQLite."""
    entry = ActivityLog(
        action=action,
        details=details,
        case_id=case_id,
        evidence_id=evidence_id,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    else:
        db.flush()
    return entry


def serialize_activity(entry: ActivityLog) -> ActivityLogResponse:
    """Convert an ActivityLog ORM row to its API schema representation."""
    return ActivityLogResponse(
        id=entry.id,
        case_id=entry.case_id,
        case_title=entry.case.title if entry.case else None,
        evidence_id=entry.evidence_id,
        evidence_filename=entry.evidence.original_filename if entry.evidence else None,
        action=entry.action,
        details=entry.details,
        created_at=entry.created_at,
    )


def list_activities(
    db: Session,
    *,
    case_id: str | None = None,
    action: str | None = None,
    search: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> ActivityLogListResponse:
    """List activity logs ordered newest-first with optional filtering."""
    filters = []
    if case_id:
        filters.append(ActivityLog.case_id == case_id)
    if action:
        filters.append(ActivityLog.action == action)
    if search:
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                ActivityLog.action.ilike(pattern),
                ActivityLog.details.ilike(pattern),
                ActivityLog.id.ilike(pattern),
            )
        )

    total_stmt = select(func.count(ActivityLog.id))
    query_stmt = (
        select(ActivityLog)
        .options(joinedload(ActivityLog.case), joinedload(ActivityLog.evidence))
        .order_by(ActivityLog.created_at.desc())
        .limit(limit)
        .offset(offset)
    )

    if filters:
        total_stmt = total_stmt.where(*filters)
        query_stmt = query_stmt.where(*filters)

    total = db.scalar(total_stmt) or 0
    rows = db.scalars(query_stmt).unique().all()

    return ActivityLogListResponse(
        items=[serialize_activity(row) for row in rows],
        total=total,
    )
