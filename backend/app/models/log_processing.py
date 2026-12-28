"""SQLAlchemy ORM models for Phase 1 Person 3: Log Processing and Normalization."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base
from app.utils.time_utils import utc_now

if TYPE_CHECKING:
    from app.models.case import InvestigationCase
    from app.models.evidence import Evidence


class ProcessingRunStatus(str, enum.Enum):
    """Execution outcome for a log processing run."""

    COMPLETED = "completed"
    COMPLETED_WITH_ERRORS = "completed_with_errors"
    FAILED = "failed"


class DuplicateClassification(str, enum.Enum):
    """Deterministic duplicate/conflict classification for normalized records."""

    UNIQUE = "unique"
    EXACT_DUPLICATE = "exact_duplicate"
    EQUIVALENT_DUPLICATE = "equivalent_duplicate"
    CONFLICT = "conflict"


class EventCategory(str, enum.Enum):
    """Distinguishes authentication events from separated non-auth records."""

    AUTH = "auth"
    NON_AUTH = "non_auth"


class LogProcessingRun(Base):
    """Tracks each execution of log parsing/normalization for an evidence artifact.

    Older completed runs are preserved as history and marked superseded when a new
    run completes, preventing duplicate records while keeping full auditability.
    """

    __tablename__ = "log_processing_runs"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigation_cases.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    evidence_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("evidence.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    evidence_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    duplicate_scope: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="within_evidence",
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=ProcessingRunStatus.COMPLETED.value,
        index=True,
    )
    is_superseded: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        index=True,
    )
    superseded_by_run_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        nullable=True,
    )
    superseded_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    detected_schema: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="unknown",
    )
    external_case_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    external_case_title: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    total_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    auth_accepted_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    non_auth_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rejected_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    exact_duplicate_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    equivalent_duplicate_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    conflict_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    warning_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    warnings_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    error_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        index=True,
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    case: Mapped["InvestigationCase"] = relationship("InvestigationCase")
    evidence: Mapped["Evidence"] = relationship("Evidence")
    normalized_events: Mapped[List["NormalizedEvent"]] = relationship(
        "NormalizedEvent",
        back_populates="ingestion_run",
        cascade="all, delete-orphan",
    )
    rejected_records: Mapped[List["RejectedLogRecord"]] = relationship(
        "RejectedLogRecord",
        back_populates="ingestion_run",
        cascade="all, delete-orphan",
    )


class NormalizedEvent(Base):
    """Normalized authentication or non-authentication record with full provenance."""

    __tablename__ = "normalized_events"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    ingestion_run_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("log_processing_runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigation_cases.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    evidence_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("evidence.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    evidence_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    source_row_or_index: Mapped[str] = mapped_column(String(64), nullable=False)
    record_index: Mapped[int] = mapped_column(Integer, nullable=False)
    external_case_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    event_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    timestamp_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )
    raw_timestamp: Mapped[str] = mapped_column(String(64), nullable=False)
    host: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    account: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_category: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=EventCategory.AUTH.value,
        index=True,
    )
    resource: Mapped[str] = mapped_column(String(255), nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False)

    record_origin: Mapped[str] = mapped_column(String(64), nullable=False)
    source_reference: Mapped[str] = mapped_column(String(255), nullable=False)

    duplicate_status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default=DuplicateClassification.UNIQUE.value,
        index=True,
    )
    duplicate_of_event_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        nullable=True,
        index=True,
    )
    canonical_fingerprint: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )
    conflict_details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    warnings_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    ingestion_run: Mapped["LogProcessingRun"] = relationship(
        "LogProcessingRun",
        back_populates="normalized_events",
    )


class RejectedLogRecord(Base):
    """Stores malformed or invalid records with exact error reasons (never silently discarded)."""

    __tablename__ = "rejected_log_records"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    ingestion_run_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("log_processing_runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigation_cases.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    evidence_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("evidence.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    evidence_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    source_row_or_index: Mapped[str] = mapped_column(String(64), nullable=False)
    record_index: Mapped[int] = mapped_column(Integer, nullable=False)
    raw_event_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    error_codes_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    error_messages_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    raw_record_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    ingestion_run: Mapped["LogProcessingRun"] = relationship(
        "LogProcessingRun",
        back_populates="rejected_records",
    )
