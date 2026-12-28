"""Service layer aggregating strictly database-backed dashboard metrics."""

from __future__ import annotations

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from app.database.init_db import check_db_connection
from app.models.case import CaseStatus, InvestigationCase
from app.models.evidence import Evidence, EvidenceFileType, IntegrityStatus
from app.schemas.dashboard import (
    DashboardSummaryResponse,
    FileTypeBreakdown,
    IntegrityBreakdown,
    SystemStatusSnapshot,
)
from app.services.activity_service import list_activities
from app.services.case_service import list_cases
from app.utils.time_utils import utc_now


def get_dashboard_summary(db: Session, engine: Engine) -> DashboardSummaryResponse:
    """Compute real-time Stage 0 dashboard summary strictly from SQLite."""
    case_rows = db.execute(
        select(InvestigationCase.status, func.count(InvestigationCase.id)).group_by(
            InvestigationCase.status
        )
    ).all()
    case_counts = {status: count for status, count in case_rows}
    active_cases = case_counts.get(CaseStatus.ACTIVE.value, 0)
    closed_cases = case_counts.get(CaseStatus.CLOSED.value, 0)
    archived_cases = case_counts.get(CaseStatus.ARCHIVED.value, 0)
    total_cases = active_cases + closed_cases + archived_cases

    integrity_rows = db.execute(
        select(Evidence.integrity_status, func.count(Evidence.id)).group_by(
            Evidence.integrity_status
        )
    ).all()
    integrity_map = {status: count for status, count in integrity_rows}
    integrity_breakdown = IntegrityBreakdown(
        verified=integrity_map.get(IntegrityStatus.VERIFIED.value, 0),
        mismatch=integrity_map.get(IntegrityStatus.MISMATCH.value, 0),
        missing=integrity_map.get(IntegrityStatus.MISSING.value, 0),
        unverified=integrity_map.get(IntegrityStatus.UNVERIFIED.value, 0),
    )

    type_rows = db.execute(
        select(Evidence.file_type, func.count(Evidence.id)).group_by(Evidence.file_type)
    ).all()
    type_map = {ftype: count for ftype, count in type_rows}
    file_type_breakdown = FileTypeBreakdown(
        csv=type_map.get(EvidenceFileType.CSV.value, 0),
        json=type_map.get(EvidenceFileType.JSON.value, 0),
    )

    total_evidence = file_type_breakdown.csv + file_type_breakdown.json_count

    recent_cases = list_cases(db, limit=5).items
    recent_activities = list_activities(db, limit=8).items
    db_ok, db_label = check_db_connection(engine)

    return DashboardSummaryResponse(
        total_cases=total_cases,
        active_cases=active_cases,
        closed_cases=closed_cases,
        archived_cases=archived_cases,
        total_evidence=total_evidence,
        integrity_breakdown=integrity_breakdown,
        file_type_breakdown=file_type_breakdown,
        recent_cases=recent_cases,
        recent_activities=recent_activities,
        system_status=SystemStatusSnapshot(
            backend_status="online",
            database_status=db_label if db_ok else "unreachable",
            checked_at=utc_now(),
        ),
    )
