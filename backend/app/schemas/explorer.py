"""Pydantic schemas for Phase 2 Module 8: Evidence Explorer."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import Field, field_validator

from app.schemas.activity import ActivityLogResponse
from app.schemas.common import ApiSchema
from app.schemas.integrity import IntegrityHistoryItemResponse
from app.schemas.log_processing import LogProcessingRunResponse
from app.utils.time_utils import ensure_utc

ExplorerIntegrityStatusLiteral = Literal["verified", "mismatch", "missing", "unverified"]
ExplorerFileTypeLiteral = Literal["csv", "json"]
ExplorerProcessedStateLiteral = Literal["all", "processed", "unprocessed"]
ExplorerSortByLiteral = Literal[
    "uploaded_at",
    "original_filename",
    "file_size",
    "integrity_status",
]
ExplorerSortOrderLiteral = Literal["asc", "desc"]
ExplorerPreviewModeLiteral = Literal["csv_table", "json_records", "json_object", "raw_text"]
ExplorerFileStateLiteral = Literal["available", "mismatch", "missing", "inaccessible"]


class ExplorerEvidenceListItem(ApiSchema):
    """Paginated Evidence Explorer catalog entry enriched with processing/analysis counts."""

    id: str
    case_id: str
    case_title: Optional[str] = None
    case_status: Optional[str] = None
    original_filename: str
    file_type: ExplorerFileTypeLiteral
    file_size: int
    sha256_hash: str
    storage_reference: str
    integrity_status: ExplorerIntegrityStatusLiteral
    uploaded_at: datetime
    last_verified_at: Optional[datetime] = None

    is_processed: bool = False
    latest_run_status: Optional[str] = None
    active_runs_count: int = 0
    superseded_runs_count: int = 0
    normalized_events_count: int = 0
    auth_events_count: int = 0
    non_auth_events_count: int = 0
    rejected_records_count: int = 0
    conflict_events_count: int = 0
    integrity_checks_count: int = 0

    @field_validator("uploaded_at", mode="after")
    @classmethod
    def normalize_uploaded_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)

    @field_validator("last_verified_at", mode="after")
    @classmethod
    def normalize_verified_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        return ensure_utc(value) if value is not None else None


class ExplorerEvidenceListResponse(ApiSchema):
    """Paginated and sortable Evidence Explorer listing response."""

    items: list[ExplorerEvidenceListItem]
    total: int
    page: int
    page_size: int
    total_pages: int
    sort_by: ExplorerSortByLiteral
    sort_order: ExplorerSortOrderLiteral


class ExplorerCaseContext(ApiSchema):
    """Case metadata associated with an explored evidence artifact."""

    id: str
    title: str
    status: str
    description: str
    investigation_scope: str
    source_information: str


class ExplorerTimelineSummary(ApiSchema):
    """Read-only timeline bounds for events derived from this evidence artifact."""

    total_events: int = 0
    auth_events: int = 0
    non_auth_events: int = 0
    earliest_timestamp_utc: Optional[datetime] = None
    latest_timestamp_utc: Optional[datetime] = None

    @field_validator("earliest_timestamp_utc", "latest_timestamp_utc", mode="after")
    @classmethod
    def normalize_optional_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        return ensure_utc(value) if value is not None else None


class ExplorerDetectionRef(ApiSchema):
    """Compact read-only reference to a Module 6 detection finding citing this evidence."""

    finding_id: str
    rule_id: str
    rule_name: str
    finding_type: str
    severity: str
    title: str
    account: Optional[str] = None
    first_seen_utc: datetime
    last_seen_utc: datetime
    supporting_event_ids: list[str] = Field(default_factory=list)

    @field_validator("first_seen_utc", "last_seen_utc", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class ExplorerCorrelationGroupRef(ApiSchema):
    """Compact read-only reference to a Module 7 candidate group citing this evidence."""

    group_id: str
    title: str
    account: str
    host: str
    source_ip: str
    event_count: int
    first_seen_utc: datetime
    last_seen_utc: datetime
    event_ids: list[str] = Field(default_factory=list)

    @field_validator("first_seen_utc", "last_seen_utc", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class ExplorerCorrelationLinkRef(ApiSchema):
    """Compact read-only reference to a Module 7 correlation link citing this evidence."""

    correlation_id: str
    rule_id: str
    relationship_type: str
    confidence_tier: str
    title: str
    source_event_id: str
    target_event_id: Optional[str] = None


class ExplorerEvidenceDetailResponse(ApiSchema):
    """Unified read-only dossier combining Modules 1–7 context for one evidence artifact."""

    evidence: ExplorerEvidenceListItem
    case: ExplorerCaseContext
    hash_context_note: str
    access_control_note: str
    timeline_summary: ExplorerTimelineSummary
    processing_runs: list[LogProcessingRunResponse] = Field(default_factory=list)
    integrity_history: list[IntegrityHistoryItemResponse] = Field(default_factory=list)
    integrity_history_total: int = 0
    detection_findings: list[ExplorerDetectionRef] = Field(default_factory=list)
    correlation_groups: list[ExplorerCorrelationGroupRef] = Field(default_factory=list)
    correlation_links: list[ExplorerCorrelationLinkRef] = Field(default_factory=list)
    correlation_links_total: int = 0
    recent_activities: list[ActivityLogResponse] = Field(default_factory=list)
    uncertainty_notes: list[str] = Field(default_factory=list)


class ExplorerPreviewResponse(ApiSchema):
    """Bounded, read-only in-app preview of an original vault CSV or JSON artifact.

    Does NOT modify original bytes, does NOT update `Evidence.integrity_status`,
    and distinguishes in-memory preview byte hashing from explicit verification checks.
    """

    evidence_id: str
    case_id: str
    original_filename: str
    file_type: ExplorerFileTypeLiteral
    file_size: int
    storage_reference: str
    recorded_sha256: str
    db_integrity_status: ExplorerIntegrityStatusLiteral
    db_last_verified_at: Optional[datetime] = None

    file_state: ExplorerFileStateLiteral
    observed_bytes_sha256: Optional[str] = None
    matches_recorded_sha256: Optional[bool] = None
    preview_mode: ExplorerPreviewModeLiteral
    hash_comparison_note: str
    encoding: str = "utf-8"

    columns: list[str] = Field(default_factory=list)
    rows: list[list[str]] = Field(default_factory=list)
    json_items: list[Any] = Field(default_factory=list)
    json_structure_note: Optional[str] = None
    raw_excerpt: str = ""
    raw_excerpt_bytes: int = 0
    max_raw_bytes: int = 131072
    truncated: bool = False
    parse_warning: Optional[str] = None

    page: int = 1
    page_size: int = 50
    total_rows_or_items: int = 0
    total_pages: int = 0

    @field_validator("db_last_verified_at", mode="after")
    @classmethod
    def normalize_optional_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        return ensure_utc(value) if value is not None else None
