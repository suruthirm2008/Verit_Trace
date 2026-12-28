"""Pydantic schemas for Phase 2 Module 7: Event Correlation."""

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

CorrelationConfidenceLiteral = Literal[
    "directly_observed",
    "possible_review",
    "weak_ambiguous",
    "contradictory_or_missing",
]
CorrelationIntegrityStatusLiteral = Literal["verified", "mismatch", "missing", "unverified"]


class CorrelationThresholds(ApiSchema):
    """Configurable bounded windows and grouping caps applied to correlation."""

    resource_window_minutes: int = 60
    session_window_minutes: int = 120
    failed_auth_window_minutes: int = 30
    network_window_minutes: int = 30
    ip_reference_window_minutes: int = 1440
    max_group_span_minutes: int = 240


class CorrelationCaseMetadata(ApiSchema):
    """Minimal investigation case metadata for correlation output."""

    id: str
    title: str
    status: str


class CorrelationEvidenceSource(ApiSchema):
    """Originating evidence artifact reference (no OS paths exposed)."""

    evidence_id: str
    original_filename: str
    file_type: str
    storage_reference: str
    integrity_status: CorrelationIntegrityStatusLiteral
    last_verified_at: Optional[datetime] = None
    event_count: int = 0

    @field_validator("last_verified_at", mode="after")
    @classmethod
    def normalize_optional_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        return ensure_utc(value) if value is not None else None


class CorrelationEventRef(ApiSchema):
    """Full normalized event reference preserving raw timestamp and evidence provenance."""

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

    evidence_id: str
    original_filename: str
    evidence_file_type: str
    evidence_storage_reference: str
    evidence_sha256: str
    current_recorded_sha256: str
    hash_matches_current_baseline: bool
    evidence_integrity_status: CorrelationIntegrityStatusLiteral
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


class CorrelationDetectionAnchor(ApiSchema):
    """Read-only anchor linking a Module 6 auth finding to correlated events."""

    finding_id: str
    rule_id: str
    rule_name: str
    severity: str
    finding_type: str
    title: str
    supporting_event_ids: list[str] = Field(default_factory=list)
    linked_group_ids: list[str] = Field(default_factory=list)


class CorrelationLink(ApiSchema):
    """Deterministic pairwise relationship or data-quality record with explicit confidence."""

    correlation_id: str
    rule_id: str
    relationship_type: str
    confidence_tier: CorrelationConfidenceLiteral
    base_confidence_tier: CorrelationConfidenceLiteral
    title: str
    time_delta_seconds: Optional[int] = None
    matched_attributes: list[str] = Field(default_factory=list)
    unmatched_or_missing_attributes: list[str] = Field(default_factory=list)
    observed_facts: list[str] = Field(default_factory=list)
    analytical_interpretation: str
    caution_note: str
    source_event: CorrelationEventRef
    target_event: Optional[CorrelationEventRef] = None
    related_events: list[CorrelationEventRef] = Field(default_factory=list)
    linked_finding_ids: list[str] = Field(default_factory=list)
    evidence_sources: list[CorrelationEvidenceSource] = Field(default_factory=list)
    uncertainty_notes: list[str] = Field(default_factory=list)


class CandidateIncidentGroup(ApiSchema):
    """Bounded review cluster constructed strictly from directly_observed & possible_review links."""

    group_id: str
    title: str
    grouping_basis: str
    max_group_span_minutes: int
    actual_span_seconds: int
    account: str
    host: str
    source_ip: str
    first_seen_utc: datetime
    last_seen_utc: datetime
    event_count: int
    correlation_count: int
    confidence_breakdown: dict[str, int] = Field(default_factory=dict)
    event_ids: list[str] = Field(default_factory=list)
    events: list[CorrelationEventRef] = Field(default_factory=list)
    correlation_ids: list[str] = Field(default_factory=list)
    linked_finding_ids: list[str] = Field(default_factory=list)
    evidence_sources: list[CorrelationEvidenceSource] = Field(default_factory=list)
    uncertainty_notes: list[str] = Field(default_factory=list)

    @field_validator("first_seen_utc", "last_seen_utc", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class ContextualMarkerItem(ApiSchema):
    """Isolated integrity_check / collection marker excluded from operational chains."""

    event: CorrelationEventRef
    isolation_reason: str


class CorrelationSummary(ApiSchema):
    """Case-level correlation metrics plus completeness and uncertainty statistics."""

    total_candidate_groups: int = 0
    total_correlations: int = 0
    directly_observed_count: int = 0
    possible_review_count: int = 0
    weak_ambiguous_count: int = 0
    contradictory_or_missing_count: int = 0
    by_rule: dict[str, int] = Field(default_factory=dict)
    links_truncated: bool = False
    max_links_cap: int = 2000

    raw_events_count: int = 0
    evaluated_events_count: int = 0
    excluded_within_file_duplicates_count: int = 0
    collapsed_cross_file_copies_count: int = 0
    conflict_events_count: int = 0
    cross_file_conflict_events_count: int = 0
    contextual_markers_count: int = 0
    detection_anchors_count: int = 0
    missing_source_ip_events_count: int = 0
    missing_host_events_count: int = 0

    case_rejected_records_count: int = 0
    case_unprocessed_evidence_count: int = 0
    unprocessed_evidence_filenames: list[str] = Field(default_factory=list)
    case_failed_runs_count: int = 0
    case_flagged_evidence_count: int = 0
    flagged_evidence_filenames: list[str] = Field(default_factory=list)
    case_superseded_runs_count: int = 0


class CorrelationFacets(ApiSchema):
    """Filter options derived strictly from actual case records."""

    accounts: list[str] = Field(default_factory=list)
    source_ips: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    evidence_sources: list[CorrelationEvidenceSource] = Field(default_factory=list)


class CorrelationReportResponse(ApiSchema):
    """Cohesive read-only response for Phase 2 Module 7: Event Correlation."""

    case: CorrelationCaseMetadata
    disclaimer: str
    thresholds: CorrelationThresholds
    summary: CorrelationSummary
    candidate_groups: list[CandidateIncidentGroup]
    correlations: list[CorrelationLink]
    contextual_markers: list[ContextualMarkerItem]
    detection_anchors: list[CorrelationDetectionAnchor]
    facets: CorrelationFacets
    include_superseded: bool = False
    include_contextual_markers: bool = False
