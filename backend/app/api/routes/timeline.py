"""Read-only REST API endpoints for Phase 2 Module 5: Incident Timeline Reconstruction."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.schemas.timeline import TimelineResponse
from app.services import timeline_service

router = APIRouter()


@router.get(
    "/cases/{case_id}/timeline",
    response_model=TimelineResponse,
    summary="Reconstruct a chronological, evidence-traceable incident timeline for a case",
)
def get_case_timeline(
    case_id: str,
    start_time: str | None = Query(
        default=None,
        max_length=64,
        description="Inclusive start timestamp in ISO-8601 format with explicit timezone (UTC recommended).",
    ),
    end_time: str | None = Query(
        default=None,
        max_length=64,
        description="Inclusive end timestamp in ISO-8601 format with explicit timezone (UTC recommended).",
    ),
    evidence_id: str | None = Query(default=None, max_length=64),
    account: str | None = Query(default=None, max_length=128),
    source_ip: str | None = Query(default=None, max_length=45),
    event_type: str | None = Query(default=None, max_length=64),
    outcome: str | None = Query(default=None, max_length=32),
    event_category: Literal["auth", "non_auth", "all"] = Query(default="auth"),
    duplicate_status: Literal[
        "all",
        "unique",
        "exact_duplicate",
        "equivalent_duplicate",
        "conflict",
    ] = Query(default="all"),
    search: str | None = Query(default=None, max_length=200),
    sort_order: Literal["asc", "desc"] = Query(default="asc"),
    include_superseded: bool = Query(default=False),
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> TimelineResponse:
    return timeline_service.get_case_timeline(
        db,
        case_id=case_id,
        start_time=start_time,
        end_time=end_time,
        evidence_id=evidence_id,
        account=account,
        source_ip=source_ip,
        event_type=event_type,
        outcome=outcome,
        event_category=event_category,
        duplicate_status=duplicate_status,
        search=search,
        sort_order=sort_order,
        include_superseded=include_superseded,
        page=page,
        page_size=page_size,
    )
