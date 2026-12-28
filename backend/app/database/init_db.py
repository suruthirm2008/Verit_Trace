"""Database schema initialization and health check utilities."""

from __future__ import annotations

from sqlalchemy import Engine, text

# Import models so SQLAlchemy registers all tables on Base.metadata
from app.models import (  # noqa: F401
    ActivityLog,
    Base,
    Evidence,
    IntegrityCheckRecord,
    InvestigationCase,
    LogProcessingRun,
    NormalizedEvent,
    RejectedLogRecord,
)


def init_db(target_engine: Engine) -> None:
    """Create Stage 0 and additive Phase 1 tables if they do not already exist."""
    Base.metadata.create_all(bind=target_engine)


def check_db_connection(target_engine: Engine) -> tuple[bool, str]:
    """Verify database connectivity with a lightweight query."""
    try:
        with target_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True, "connected"
    except Exception:
        return False, "unreachable"
