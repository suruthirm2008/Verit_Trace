"""Pydantic schemas for Phase 2 Module 5: Incident Timeline Reconstruction."""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import Field, field_validator

from app.schemas.common import ApiSchema
from app.schemas.log_processing import (
    DuplicateStatusLiteral,
    EventCategoryLiteral,
    ProcessingWarning,
)
from app.utils.time_utils import ensure_utc

TimelineSortOrderLiteral = Literal["asc", "desc"]
TimelineCategoryFilterLiteral = Literal["auth", "non_auth", "all"]
EvidenceIntegrityStatusLiteral = Literal["verified", "mismatch", "missing", "unverified"]


class TimelineCaseMetadata(ApiSchema):
    """Minimal case context accompanying a reconstructed timeline."""

    id: str
    title: str
    status: str


class TimelineEventItem(ApiSchema):
    """Single chronological normalized event enriched with live evidence metadata."""

    # Normalized event identity & run context
    id: str
    ingestion_run_id: str
    run_is_superseded: bool = False
    case_id: str
    external_case_id: Optional[str] = None

    # Timing (normalized UTC + verbatim original timestamp)
    timestamp_utc: datetime
    raw_timestamp: str
    has_timezone_difference: bool = False

    # Core event attributes
    event_id: str
    host: str
    account: str
    source_ip: Optional[str] = None
    action: str
    outcome: str
    event_type: str
    event_category: EventCategoryLiteral
    resource: str
    details: str

    # Duplicate / conflict preservation (never silently dropped)
    duplicate_status: DuplicateStatusLiteral
    duplicate_of_event_id: Optional[str] = None
    canonical_fingerprint: str
    conflict_details: Optional[str] = None
    warnings: list[ProcessingWarning] = Field(default_factory=list)

    # Evidence traceability & live DB integrity metadata (read-only snapshot)
    evidence_id: str
    original_filename: str
    evidence_file_type: str
    evidence_storage_reference: str
    evidence_sha256: str  # Recorded during log processing
    current_recorded_sha256: str  # Current DB upload baseline hash (not a live disk re-hash)
    hash_matches_current_baseline: bool  # True iff processing snapshot matches DB baseline
    evidence_integrity_status: EvidenceIntegrityStatusLiteral
    evidence_last_verified_at: Optional[datetime] = None
    source_row_or_index: str
    record_index: int
    record_origin: str
    source_reference: str
    created_at: datetime

    @field_validator("timestamp_utc", "created_at", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)

    @field_validator("evidence_last_verified_at", mode="after")
    @classmethod
    def normalize_optional_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        return ensure_utc(value) if value is not None else None


class TimelineEvidenceFacet(ApiSchema):
    """Evidence artifact option for timeline filtering."""

    id: str
    original_filename: str
    file_type: str
    integrity_status: EvidenceIntegrityStatusLiteral
    event_count: int


class TimelineFacets(ApiSchema):
    """Filter dropdown options derived strictly from actual case records."""

    accounts: list[str] = Field(default_factory=list)
    source_ips: list[str] = Field(default_factory=list)
    event_types: list[str] = Field(default_factory=list)
    outcomes: list[str] = Field(default_factory=list)
    evidence_sources: list[TimelineEvidenceFacet] = Field(default_factory=list)


class TimelineSummary(ApiSchema):
    """Filtered timeline counts alongside case-level completeness and uncertainty stats."""

    # Counts over events matching the active filters (before pagination)
    total_matching_events: int = 0
    earliest_timestamp_utc: Optional[datetime] = None
    latest_timestamp_utc: Optional[datetime] = None

    success_count: int = 0
    failed_count: int = 0
    denied_count: int = 0
    blocked_count: int = 0
    other_outcome_count: int = 0

    auth_count: int = 0
    non_auth_count: int = 0

    unique_count: int = 0
    exact_duplicate_count: int = 0
    equivalent_duplicate_count: int = 0
    conflict_count: int = 0

    # Completeness & uncertainty indicators (scoped to case / optional evidence_id)
    case_rejected_records_count: int = 0
    case_non_auth_events_count: int = 0
    case_unprocessed_evidence_count: int = 0
    unprocessed_evidence_filenames: list[str] = Field(default_factory=list)
    case_failed_runs_count: int = 0
    case_flagged_evidence_count: int = 0
    flagged_evidence_filenames: list[str] = Field(default_factory=list)
    case_superseded_runs_count: int = 0

    @field_validator("earliest_timestamp_utc", "latest_timestamp_utc", mode="after")
    @classmethod
    def normalize_optional_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        return ensure_utc(value) if value is not None else None


class TimelineResponse(ApiSchema):
    """Cohesive read-only response for Incident Timeline Reconstruction."""

    case: TimelineCaseMetadata
    items: list[TimelineEventItem]
    summary: TimelineSummary
    facets: TimelineFacets
    total: int
    page: int
    page_size: int
    total_pages: int
    sort_order: TimelineSortOrderLiteral
    event_category: TimelineCategoryFilterLiteral
    include_superseded: bool = False
