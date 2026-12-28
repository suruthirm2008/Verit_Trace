"""System health and safe non-secret configuration endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status

from app.core.config import Settings, get_settings
from app.database.init_db import check_db_connection
from app.schemas.health import HealthResponse, StorageInfo
from app.utils.time_utils import utc_now

router = APIRouter()


@router.get("/health", response_model=HealthResponse, summary="Check backend and database health")
def health_check(
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
) -> HealthResponse:
    """Return live backend status, SQLite connectivity, and safe vault configuration."""
    db_ok, db_label = check_db_connection(request.app.state.engine)
    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return HealthResponse(
        status="healthy" if db_ok else "degraded",
        app_name=settings.app_name,
        app_stage=settings.app_stage,
        version=settings.app_version,
        backend="online",
        database=db_label,
        database_engine="SQLite",
        storage=StorageInfo(
            vault_mode="isolated_local_storage",
            allowed_formats=["CSV", "JSON"],
            max_upload_size_mb=settings.max_upload_size_mb,
            hash_algorithm=settings.hash_algorithm,
            encryption_at_rest=False,
            integrity_note=(
                "SHA-256 hashing provides integrity verification only. "
                "Encryption at rest and digital signatures are planned for later stages."
            ),
        ),
        checked_at=utc_now(),
    )
