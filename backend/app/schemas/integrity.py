"""Pydantic schemas for Phase 1 Person 4: Evidence Integrity history, batch verify, and manifests."""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import Field, field_validator

from app.schemas.case import CaseStatusLiteral
from app.schemas.common import ApiSchema
from app.schemas.evidence import (
    EvidenceTypeLiteral,
    EvidenceVerificationResponse,
    IntegrityCheckOutcomeLiteral,
    IntegrityStatusLiteral,
)
from app.utils.time_utils import ensure_utc

TriggerSourceLiteral = Literal["single_verify", "case_batch_verify"]


class IntegrityHistoryItemResponse(ApiSchema):
    """Single immutable verification check record."""

    id: str
    case_id: str
    evidence_id: str
    original_filename: str
    recorded_sha256: str
    computed_sha256: Optional[str] = None
    matches: bool
    check_outcome: IntegrityCheckOutcomeLiteral
    trigger_source: TriggerSourceLiteral
    details: str
    checked_at: datetime

    @field_validator("checked_at", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class IntegrityHistoryListResponse(ApiSchema):
    """Paginated verification history list."""

    items: list[IntegrityHistoryItemResponse]
    total: int
    page: int = 1
    page_size: int = 50
    total_pages: int = 0


class CaseIntegrityVerifyResponse(ApiSchema):
    """Aggregated results for verifying all evidence artifacts in an investigation case."""

    case_id: str
    case_title: str
    checked_at: datetime
    total_checked: int
    verified_count: int
    mismatch_count: int
    missing_count: int
    inaccessible_count: int
    items: list[EvidenceVerificationResponse]

    @field_validator("checked_at", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class ManifestCaseMetadata(ApiSchema):
    """Non-secret investigation case metadata included inside an evidence manifest."""

    id: str
    title: str
    status: CaseStatusLiteral
    description: str
    investigation_scope: str
    source_information: str
    created_at: datetime
    updated_at: datetime

    @field_validator("created_at", "updated_at", mode="after")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class ManifestIntegritySummary(ApiSchema):
    """Current integrity distribution of evidence included in the manifest."""

    total_evidence: int
    verified: int
    mismatch: int
    missing: int
    unverified: int


class ManifestEvidenceItem(ApiSchema):
    """Single evidence entry in a generated manifest.

    Explicitly separates the upload-time recorded SHA-256 hash from the hash
    computed during an actual verification check. Never exposes OS paths.
    """

    evidence_id: str
    original_filename: str
    file_type: EvidenceTypeLiteral
    file_size: int
    recorded_sha256: str
    storage_reference: str
    integrity_status: IntegrityStatusLiteral
    uploaded_at: datetime
    last_verified_at: Optional[datetime] = None
    latest_check_id: Optional[str] = None
    latest_check_outcome: Optional[IntegrityCheckOutcomeLiteral] = None
    latest_verified_sha256: Optional[str] = None
    latest_checked_at: Optional[datetime] = None

    @field_validator("uploaded_at", mode="after")
    @classmethod
    def normalize_uploaded_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)

    @field_validator("last_verified_at", "latest_checked_at", mode="after")
    @classmethod
    def normalize_optional_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        return ensure_utc(value) if value is not None else None


class EvidenceManifestResponse(ApiSchema):
    """Downloadable JSON evidence manifest for an investigation case."""

    manifest_version: str = "1.0"
    hash_algorithm: str = "SHA-256"
    generated_at: datetime
    hash_provenance_note: str = Field(
        default=(
            "recorded_sha256 is captured at upload time; latest_verified_sha256 reflects the "
            "most recent explicit integrity check. Generating a manifest does NOT verify files."
        )
    )
    case: ManifestCaseMetadata
    integrity_summary: ManifestIntegritySummary
    evidence_items: list[ManifestEvidenceItem]
    manifest_sha256: str

    @field_validator("generated_at", mode="after")
    @classmethod
    def normalize_generated_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)
