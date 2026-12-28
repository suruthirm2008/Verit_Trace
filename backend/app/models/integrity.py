"""SQLAlchemy ORM model for persistent, non-overwriting evidence integrity history."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base
from app.utils.time_utils import utc_now

if TYPE_CHECKING:
    from app.models.case import InvestigationCase
    from app.models.evidence import Evidence


class IntegrityCheckOutcome(str, enum.Enum):
    """Granular outcome of an individual integrity verification attempt.

    Note: Evidence.integrity_status remains restricted to the four canonical
    values (verified, mismatch, missing, unverified), while 'inaccessible'
    is tracked here whenever reading the stored file fails due to I/O or path errors.
    """

    VERIFIED = "verified"
    MISMATCH = "mismatch"
    MISSING = "missing"
    INACCESSIBLE = "inaccessible"


class IntegrityCheckRecord(Base):
    """Immutable audit record of each SHA-256 integrity verification run."""

    __tablename__ = "integrity_check_records"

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
    recorded_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    computed_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    matches: Mapped[bool] = mapped_column(Boolean, nullable=False)
    check_outcome: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    trigger_source: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="single_verify",
    )
    details: Mapped[str] = mapped_column(Text, nullable=False)
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        index=True,
    )

    case: Mapped["InvestigationCase"] = relationship("InvestigationCase")
    evidence: Mapped["Evidence"] = relationship("Evidence")
