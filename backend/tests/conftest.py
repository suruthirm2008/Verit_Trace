"""Shared pytest fixtures providing an isolated SQLite DB and evidence vault."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.database.init_db import init_db
from app.database.session import get_db
from app.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    """Create isolated settings pointing to a temporary SQLite DB and vault."""
    db_path = tmp_path / "test_forensics.db"
    evidence_dir = tmp_path / "evidence_vault"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    return Settings(
        database_url=f"sqlite:///{db_path.as_posix()}",
        evidence_storage_dir=evidence_dir,
        max_upload_size_mb=1,
        cors_origins="http://localhost:5173",
    )


@pytest.fixture()
def test_engine(test_settings: Settings):
    engine = create_engine(
        test_settings.database_url,
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    init_db(engine)
    yield engine
    engine.dispose()


@pytest.fixture()
def client(test_engine, test_settings: Settings) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient wired to the isolated test DB and vault."""
    TestingSessionLocal = sessionmaker(
        bind=test_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )

    def override_get_db() -> Generator[Session, None, None]:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    def override_get_settings() -> Settings:
        return test_settings

    app = create_app(custom_engine=test_engine)
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_settings] = override_get_settings

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def sample_case_payload() -> dict[str, str]:
    return {
        "title": "Unauthorized SSH Access Review",
        "description": "Investigating repeated SSH authentication failures from external IP addresses.",
        "investigation_scope": "Linux bastion host auth logs between 2026-12-01 and 2026-12-03 UTC.",
        "source_information": "SIEM export ticket INC-1042",
    }
