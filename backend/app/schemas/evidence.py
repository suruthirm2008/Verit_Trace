"""Pydantic schemas for evidence upload, metadata, and integrity verification."""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import field_validator

from app.schemas.common import ApiSchema
from app.utils.time_utils import ensure_utc

EvidenceTypeLiteral = Literal["csv", "json"]
IntegrityStatusLiteral = Literal["verified", "mismatch", "missing", "unverified"]
IntegrityCheckOutcomeLiteral = Literal["verified", "mismatch", "missing", "inaccessible"]
BatchItemStatusLiteral = Literal["uploaded", "duplicate", "rejected", "failed"]


class EvidenceResponse(ApiSchema):
    """API representation of an evidence record.

    Intentionally omits raw OS filesystem paths; exposes only the opaque
    logical storage_reference.
    """

    id: str
    case_id: str
    case_title: Optional[str] = None
    original_filename: str
    file_type: EvidenceTypeLiteral
    file_size: int
    sha256_hash: str
    storage_reference: str
    integrity_status: IntegrityStatusLiteral
    uploaded_at: datetime
    last_verified_at: Optional[datetime] = None

    @field_validator("uploaded_at", mode="after")
    @classmethod
    def normalize_uploaded_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)

    @field_validator("last_verified_at", mode="after")
    @classmethod
    def normalize_verified_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        return ensure_utc(value) if value is not None else None


class EvidenceListResponse(ApiSchema):
    """Collection response for evidence metadata records."""

    items: list[EvidenceResponse]
    total: int


class EvidenceVerificationResponse(ApiSchema):
    """Result returned when verifying a stored evidence artifact via SHA-256."""

    check_id: Optional[str] = None
    evidence_id: str
    case_id: str
    original_filename: str
    recorded_sha256: str
    computed_sha256: Optional[str] = None
    matches: bool
    integrity_status: IntegrityStatusLiteral
    check_outcome: Optional[IntegrityCheckOutcomeLiteral] = None
    checked_at: datetime
    message: str

    @field_validator("checked_at", mode="after")
    @classmethod
    def normalize_checked_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class BatchEvidenceItemResult(ApiSchema):
    """Per-file outcome returned for a multi-file batch evidence upload."""

    original_filename: str
    status: BatchItemStatusLiteral
    file_size: int = 0
    sha256_hash: Optional[str] = None
    error_code: Optional[str] = None
    message: str
    evidence: Optional[EvidenceResponse] = None
    existing_evidence_id: Optional[str] = None
    existing_original_filename: Optional[str] = None


class BatchEvidenceUploadResponse(ApiSchema):
    """Aggregated summary and per-file outcomes for a batch upload."""

    case_id: str
    total_files: int
    uploaded_count: int
    duplicate_count: int
    failed_count: int
    results: list[BatchEvidenceItemResult]
