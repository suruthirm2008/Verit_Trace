"""Pydantic schemas for Phase 1 Person 3: Log Processing and Normalization."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import Field, field_validator

from app.schemas.common import ApiSchema
from app.utils.time_utils import ensure_utc

RunStatusLiteral = Literal["completed", "completed_with_errors", "failed"]
DuplicateStatusLiteral = Literal[
    "unique",
    "exact_duplicate",
    "equivalent_duplicate",
    "conflict",
]
EventCategoryLiteral = Literal["auth", "non_auth"]


class ProcessingWarning(ApiSchema):
    """Structured warning generated during parsing, alias mapping, or case cross-check."""

    code: str
    message: str


class LogProcessingRunResponse(ApiSchema):
    """Summary metadata for a single evidence log processing execution."""

    id: str
    case_id: str
    evidence_id: str
    original_filename: str
    evidence_sha256: str
    duplicate_scope: str = "within_evidence"
    status: RunStatusLiteral
    is_superseded: bool = False
    superseded_by_run_id: Optional[str] = None
    superseded_at: Optional[datetime] = None
    detected_schema: str
    external_case_id: Optional[str] = None
    external_case_title: Optional[str] = None
    total_records: int
    auth_accepted_count: int
    non_auth_count: int
    rejected_count: int
    unique_count: int
    exact_duplicate_count: int
    equivalent_duplicate_count: int
    conflict_count: int
    warning_count: int
    warnings: list[ProcessingWarning] = Field(default_factory=list)
    error_summary: Optional[str] = None
    started_at: datetime
    completed_at: Optional[datetime] = None

    @field_validator("started_at", mode="after")
    @classmethod
    def normalize_started_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)

    @field_validator("completed_at", "superseded_at", mode="after")
    @classmethod
    def normalize_optional_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        return ensure_utc(value) if value is not None else None


class LogProcessingRunListResponse(ApiSchema):
    """List of log processing runs ordered newest first."""

    items: list[LogProcessingRunResponse]
    total: int


class NormalizedEventResponse(ApiSchema):
    """Canonical normalized event with full evidence provenance and duplicate status."""

    id: str
    ingestion_run_id: str
    case_id: str
    evidence_id: str
    original_filename: str
    evidence_sha256: str
    source_row_or_index: str
    record_index: int
    external_case_id: Optional[str] = None
    event_id: str
    timestamp_utc: datetime
    raw_timestamp: str
    host: str
    account: str
    source_ip: Optional[str] = None
    action: str
    outcome: str
    event_type: str
    event_category: EventCategoryLiteral
    resource: str
    details: str
    record_origin: str
    source_reference: str
    duplicate_status: DuplicateStatusLiteral
    duplicate_of_event_id: Optional[str] = None
    canonical_fingerprint: str
    conflict_details: Optional[str] = None
    warnings: list[ProcessingWarning] = Field(default_factory=list)
    created_at: datetime

    @field_validator("timestamp_utc", "created_at", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class NormalizedEventListResponse(ApiSchema):
    """Paginated normalized events response."""

    items: list[NormalizedEventResponse]
    total: int
    page: int = 1
    page_size: int = 50
    total_pages: int = 0


class RejectedLogRecordResponse(ApiSchema):
    """Malformed or invalid record captured with explicit error codes and details."""

    id: str
    ingestion_run_id: str
    case_id: str
    evidence_id: str
    original_filename: str
    evidence_sha256: str
    source_row_or_index: str
    record_index: int
    raw_event_id: Optional[str] = None
    error_codes: list[str]
    error_messages: list[str]
    raw_record: Any
    created_at: datetime

    @field_validator("created_at", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class RejectedLogRecordListResponse(ApiSchema):
    """Paginated rejected log records response."""

    items: list[RejectedLogRecordResponse]
    total: int
    page: int = 1
    page_size: int = 50
    total_pages: int = 0


class ProcessEvidenceResponse(ApiSchema):
    """Response returned when processing an evidence file."""

    run: LogProcessingRunResponse
    message: str
