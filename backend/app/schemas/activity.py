"""Pydantic schemas for application activity logs."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import field_validator

from app.schemas.common import ApiSchema
from app.utils.time_utils import ensure_utc


class ActivityLogResponse(ApiSchema):
    """API representation of a recorded application activity event."""

    id: str
    case_id: Optional[str] = None
    case_title: Optional[str] = None
    evidence_id: Optional[str] = None
    evidence_filename: Optional[str] = None
    action: str
    details: str
    created_at: datetime

    @field_validator("created_at", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class ActivityLogListResponse(ApiSchema):
    """Filtered list of application activity events."""

    items: list[ActivityLogResponse]
    total: int
