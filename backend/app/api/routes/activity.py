"""Activity log listing endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.schemas.activity import ActivityLogListResponse
from app.services import activity_service

router = APIRouter(prefix="/activity")


@router.get(
    "",
    response_model=ActivityLogListResponse,
    summary="List real application activity logs",
)
def list_activity_logs(
    case_id: str | None = Query(default=None, max_length=64),
    action: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> ActivityLogListResponse:
    return activity_service.list_activities(
        db,
        case_id=case_id,
        action=action,
        search=search,
        limit=limit,
        offset=offset,
    )
