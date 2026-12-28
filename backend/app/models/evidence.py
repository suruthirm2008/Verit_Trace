"""Evidence database model."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base
from app.utils.time_utils import utc_now

if TYPE_CHECKING:
    from app.models.activity_log import ActivityLog
    from app.models.case import InvestigationCase


class EvidenceFileType(str, enum.Enum):
    """Supported Stage 0 evidence file formats."""

    CSV = "csv"
    JSON = "json"


class IntegrityStatus(str, enum.Enum):
    """Integrity verification status computed via SHA-256."""

    VERIFIED = "verified"
    MISMATCH = "mismatch"
    MISSING = "missing"
    UNVERIFIED = "unverified"


class Evidence(Base):
    """Stores metadata for an uploaded original evidence artifact.

    Note: The original file bytes are preserved outside the web root under
    storage/evidence/{case_id}/{evidence_id}/{stored_filename}.
    SHA-256 provides integrity checking only, NOT encryption.
    """

    __tablename__ = "evidence"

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
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_filename: Mapped[str] = mapped_column(String(120), nullable=False)
    file_type: Mapped[str] = mapped_column(String(10), nullable=False, index=True)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    storage_reference: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        unique=True,
    )
    integrity_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=IntegrityStatus.UNVERIFIED.value,
        index=True,
    )
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        index=True,
    )
    last_verified_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    case: Mapped["InvestigationCase"] = relationship(
        "InvestigationCase",
        back_populates="evidence_items",
    )
    activity_logs: Mapped[List["ActivityLog"]] = relationship(
        "ActivityLog",
        back_populates="evidence",
        passive_deletes="all",
    )
