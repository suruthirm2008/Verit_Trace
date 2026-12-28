"""Pydantic schemas for dashboard summary and system health endpoints."""

from __future__ import annotations

from datetime import datetime

from pydantic import ConfigDict, Field

from app.schemas.activity import ActivityLogResponse
from app.schemas.case import CaseResponse
from app.schemas.common import ApiSchema


class IntegrityBreakdown(ApiSchema):
    """Database-backed counts of evidence records by integrity status."""

    verified: int
    mismatch: int
    missing: int
    unverified: int


class FileTypeBreakdown(ApiSchema):
    """Database-backed counts of evidence records by file format."""

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    csv: int
    json_count: int = Field(..., alias="json", serialization_alias="json")


class SystemStatusSnapshot(ApiSchema):
    """Lightweight backend & database status embedded in dashboard summary."""

    backend_status: str
    database_status: str
    checked_at: datetime


class DashboardSummaryResponse(ApiSchema):
    """Aggregated Stage 0 dashboard metrics strictly computed from SQLite."""

    total_cases: int
    active_cases: int
    closed_cases: int
    archived_cases: int
    total_evidence: int
    integrity_breakdown: IntegrityBreakdown
    file_type_breakdown: FileTypeBreakdown
    recent_cases: list[CaseResponse]
    recent_activities: list[ActivityLogResponse]
    system_status: SystemStatusSnapshot
