"""InvestigationCase database model."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import TYPE_CHECKING, List

from sqlalchemy import DateTime, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base
from app.utils.time_utils import utc_now

if TYPE_CHECKING:
    from app.models.activity_log import ActivityLog
    from app.models.evidence import Evidence


class CaseStatus(str, enum.Enum):
    """Lifecycle states for an investigation case."""

    ACTIVE = "active"
    CLOSED = "closed"
    ARCHIVED = "archived"


class InvestigationCase(Base):
    """Represents a digital forensic investigation case."""

    __tablename__ = "investigation_cases"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    investigation_scope: Mapped[str] = mapped_column(Text, nullable=False)
    source_information: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default=CaseStatus.ACTIVE.value,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    # Relationships intentionally do NOT cascade-delete evidence to protect integrity.
    evidence_items: Mapped[List["Evidence"]] = relationship(
        "Evidence",
        back_populates="case",
        passive_deletes="all",
    )
    activity_logs: Mapped[List["ActivityLog"]] = relationship(
        "ActivityLog",
        back_populates="case",
        passive_deletes="all",
    )
