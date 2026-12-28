"""Read-only REST API endpoints for Phase 2 Module 8: Evidence Explorer."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.database.session import get_db
from app.schemas.explorer import (
    ExplorerEvidenceDetailResponse,
    ExplorerEvidenceListResponse,
    ExplorerPreviewResponse,
)
from app.services import explorer_service

router = APIRouter()


@router.get(
    "/explorer/evidence",
    response_model=ExplorerEvidenceListResponse,
    summary="List evidence artifacts with pagination, sorting, filtering, and cross-module counts",
)
def list_explorer_evidence(
    case_id: str | None = Query(default=None, max_length=64),
    file_type: Literal["all", "csv", "json"] = Query(default="all"),
    integrity_status: Literal["all", "verified", "mismatch", "missing", "unverified"] = Query(
        default="all"
    ),
    processed_state: Literal["all", "processed", "unprocessed"] = Query(default="all"),
    search: str | None = Query(default=None, max_length=200),
    sort_by: Literal["uploaded_at", "original_filename", "file_size", "integrity_status"] = Query(
        default="uploaded_at"
    ),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> ExplorerEvidenceListResponse:
    return explorer_service.list_explorer_evidence(
        db,
        case_id=case_id,
        file_type=file_type,
        integrity_status=integrity_status,
        processed_state=processed_state,
        search=search,
        sort_by=sort_by,
        sort_order=sort_order,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/explorer/evidence/{evidence_id}",
    response_model=ExplorerEvidenceDetailResponse,
    summary="Get unified read-only Evidence Dossier linking Modules 1–7 for one artifact",
)
def get_explorer_evidence_detail(
    evidence_id: str,
    case_id: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
) -> ExplorerEvidenceDetailResponse:
    return explorer_service.get_explorer_evidence_detail(
        db,
        evidence_id=evidence_id,
        case_id=case_id,
    )


@router.get(
    "/explorer/evidence/{evidence_id}/preview",
    response_model=ExplorerPreviewResponse,
    summary="Bounded read-only CSV/JSON/raw preview without modifying files or DB integrity status",
)
def preview_evidence_content(
    evidence_id: str,
    response: Response,
    case_id: str | None = Query(default=None, max_length=64),
    mode: Literal["auto", "structured", "raw"] = Query(default="auto"),
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int | None = Query(default=None, ge=1, le=50),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ExplorerPreviewResponse:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return explorer_service.preview_evidence_content(
        db,
        evidence_id=evidence_id,
        settings=settings,
        mode=mode,
        page=page,
        page_size=page_size,
        case_id=case_id,
    )
