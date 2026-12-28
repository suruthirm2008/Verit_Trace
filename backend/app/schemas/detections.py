"""Pydantic schemas for Phase 2 Module 6: Suspicious Activity Detection."""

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

DetectionSeverityLiteral = Literal["high", "medium", "low", "info"]
DetectionFindingTypeLiteral = Literal["behavioral_indicator", "data_quality"]
DetectionIntegrityStatusLiteral = Literal["verified", "mismatch", "missing", "unverified"]


class DetectionThresholds(ApiSchema):
    """Configurable deterministic rule thresholds applied to a detection run."""

    failed_login_threshold: int = 3
    failed_login_window_minutes: int = 15
    fail_then_success_min_failures: int = 2
    fail_then_success_window_minutes: int = 30
    burst_threshold: int = 5
    burst_window_minutes: int = 10
    multi_ip_threshold: int = 2
    multi_ip_window_minutes: int = 1440
    multi_host_threshold: int = 2
    multi_host_window_minutes: int = 1440
    shared_ip_account_threshold: int = 2
    shared_ip_window_minutes: int = 1440


class DetectionCaseMetadata(ApiSchema):
    """Minimal investigation case context returned with detection indicators."""

    id: str
    title: str
    status: str


class DetectionEvidenceSource(ApiSchema):
    """Originating evidence artifact linked to a finding or case facet."""

    evidence_id: str
    original_filename: str
    file_type: str
    storage_reference: str
    integrity_status: DetectionIntegrityStatusLiteral
    last_verified_at: Optional[datetime] = None
    event_count: int = 0

    @field_validator("last_verified_at", mode="after")
    @classmethod
    def normalize_optional_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        return ensure_utc(value) if value is not None else None


class SupportingDetectionEvent(ApiSchema):
    """Normalized auth event supporting a detection finding with full provenance."""

    id: str
    ingestion_run_id: str
    run_is_superseded: bool = False
    case_id: str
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

    # Evidence traceability & live DB integrity status (read-only)
    evidence_id: str
    original_filename: str
    evidence_file_type: str
    evidence_storage_reference: str
    evidence_sha256: str
    current_recorded_sha256: str
    hash_matches_current_baseline: bool
    evidence_integrity_status: DetectionIntegrityStatusLiteral
    evidence_last_verified_at: Optional[datetime] = None
    source_row_or_index: str
    record_index: int
    collapsed_copy_count: int = 0
    collapsed_from_files: list[str] = Field(default_factory=list)

    @field_validator("timestamp_utc", "created_at", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)

    @field_validator("evidence_last_verified_at", mode="after")
    @classmethod
    def normalize_optional_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        return ensure_utc(value) if value is not None else None


class DetectionFinding(ApiSchema):
    """Single deterministic, explainable investigation indicator or data-quality alert."""

    finding_id: str
    rule_id: str
    rule_name: str
    rule_description: str
    finding_type: DetectionFindingTypeLiteral
    severity: DetectionSeverityLiteral
    title: str
    observed_facts: list[str] = Field(default_factory=list)
    analytical_interpretation: str
    threshold_applied: str
    account: Optional[str] = None
    accounts: list[str] = Field(default_factory=list)
    source_ip: Optional[str] = None
    source_ips: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    first_seen_utc: datetime
    last_seen_utc: datetime
    event_count: int
    excluded_duplicate_count: int = 0
    supporting_event_ids: list[str] = Field(default_factory=list)
    supporting_events: list[SupportingDetectionEvent] = Field(default_factory=list)
    evidence_sources: list[DetectionEvidenceSource] = Field(default_factory=list)
    uncertainty_notes: list[str] = Field(default_factory=list)

    @field_validator("first_seen_utc", "last_seen_utc", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class DetectionSummary(ApiSchema):
    """Case-level detection metrics plus completeness and uncertainty statistics."""

    total_findings: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    by_rule: dict[str, int] = Field(default_factory=dict)

    raw_auth_events_count: int = 0
    evaluated_auth_events_count: int = 0
    excluded_within_file_duplicates_count: int = 0
    collapsed_cross_file_copies_count: int = 0
    conflict_auth_events_count: int = 0
    cross_file_conflict_events_count: int = 0
    missing_source_ip_events_count: int = 0
    missing_host_events_count: int = 0

    case_non_auth_events_count: int = 0
    case_rejected_records_count: int = 0
    case_unprocessed_evidence_count: int = 0
    unprocessed_evidence_filenames: list[str] = Field(default_factory=list)
    case_failed_runs_count: int = 0
    case_flagged_evidence_count: int = 0
    flagged_evidence_filenames: list[str] = Field(default_factory=list)
    case_superseded_runs_count: int = 0


class DetectionFacets(ApiSchema):
    """Dynamic filter options derived from the selected case."""

    accounts: list[str] = Field(default_factory=list)
    source_ips: list[str] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    evidence_sources: list[DetectionEvidenceSource] = Field(default_factory=list)


class DetectionReportResponse(ApiSchema):
    """Read-only response payload for Suspicious Activity Detection."""

    case: DetectionCaseMetadata
    disclaimer: str
    thresholds: DetectionThresholds
    summary: DetectionSummary
    findings: list[DetectionFinding]
    facets: DetectionFacets
    include_superseded: bool = False
