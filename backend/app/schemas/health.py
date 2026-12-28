"""Pydantic schemas for system health and non-secret configuration endpoints."""

from __future__ import annotations

from datetime import datetime

from app.schemas.common import ApiSchema


class StorageInfo(ApiSchema):
    """Safe, non-secret metadata describing evidence vault configuration."""

    vault_mode: str
    allowed_formats: list[str]
    max_upload_size_mb: int
    hash_algorithm: str
    encryption_at_rest: bool
    integrity_note: str


class HealthResponse(ApiSchema):
    """Live health response reported by GET /api/health."""

    status: str
    app_name: str
    app_stage: str
    version: str
    backend: str
    database: str
    database_engine: str
    storage: StorageInfo
    checked_at: datetime
