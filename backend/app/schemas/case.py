"""Pydantic schemas for investigation case management endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import ConfigDict, Field, field_validator

from app.schemas.common import ApiSchema
from app.utils.time_utils import ensure_utc

CaseStatusLiteral = Literal["active", "closed", "archived"]
CaseSortByLiteral = Literal["updated_at", "created_at", "title", "status", "evidence_count"]
SortOrderLiteral = Literal["asc", "desc"]


class CaseEvidenceSummary(ApiSchema):
    """Per-case evidence totals grouped by format and integrity status."""

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    total: int = 0
    csv: int = 0
    json_count: int = Field(default=0, alias="json", serialization_alias="json")
    verified: int = 0
    mismatch: int = 0
    missing: int = 0
    unverified: int = 0


class CaseRecentActivity(ApiSchema):
    """Lightweight summary of the most recent recorded activity for a case."""

    id: str
    action: str
    details: str
    created_at: datetime

    @field_validator("created_at", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class CaseCreateRequest(ApiSchema):
    """Payload required to create a new investigation case."""

    title: str = Field(..., min_length=3, max_length=200, description="Short title identifying the investigation.")
    description: str = Field(..., min_length=10, max_length=4000, description="Background and purpose of the case.")
    investigation_scope: str = Field(..., min_length=5, max_length=2000, description="Systems, timeframes, or boundaries in scope.")
    source_information: str = Field(..., min_length=3, max_length=2000, description="Origin of case request or evidence sources.")


class CaseUpdateRequest(ApiSchema):
    """Payload to update editable investigation case attributes."""

    title: Optional[str] = Field(default=None, min_length=3, max_length=200)
    description: Optional[str] = Field(default=None, min_length=10, max_length=4000)
    investigation_scope: Optional[str] = Field(default=None, min_length=5, max_length=2000)
    source_information: Optional[str] = Field(default=None, min_length=3, max_length=2000)
    status: Optional[Literal["active", "closed"]] = Field(
        default=None,
        description="Update status between active and closed. Use /archive endpoint to archive.",
    )


class CaseResponse(ApiSchema):
    """API representation of an investigation case with Phase 1 summaries."""

    id: str
    title: str
    description: str
    investigation_scope: str
    source_information: str
    status: CaseStatusLiteral
    evidence_count: int = 0
    evidence_summary: CaseEvidenceSummary = Field(default_factory=CaseEvidenceSummary)
    latest_activity: Optional[CaseRecentActivity] = None
    created_at: datetime
    updated_at: datetime

    @field_validator("created_at", "updated_at", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class CaseListResponse(ApiSchema):
    """Paginated, sorted, and filtered list of investigation cases."""

    items: list[CaseResponse]
    total: int
    page: int = 1
    page_size: int = 100
    total_pages: int = 0
    sort_by: CaseSortByLiteral = "updated_at"
    sort_order: SortOrderLiteral = "desc"
