"""ActivityLog database model."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Optional

from sqlalchemy import DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base
from app.utils.time_utils import utc_now

if TYPE_CHECKING:
    from app.models.case import InvestigationCase
    from app.models.evidence import Evidence


class ActivityLog(Base):
    """Records real Stage 0 application actions for traceability."""

    __tablename__ = "activity_logs"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    case_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        ForeignKey("investigation_cases.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    evidence_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        ForeignKey("evidence.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    details: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        index=True,
    )

    case: Mapped[Optional["InvestigationCase"]] = relationship(
        "InvestigationCase",
        back_populates="activity_logs",
    )
    evidence: Mapped[Optional["Evidence"]] = relationship(
        "Evidence",
        back_populates="activity_logs",
    )
