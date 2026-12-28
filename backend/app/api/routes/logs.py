"""REST API endpoints for Phase 1 Person 3: Log Processing and Normalization."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.database.session import get_db
from app.schemas.log_processing import (
    LogProcessingRunListResponse,
    NormalizedEventListResponse,
    ProcessEvidenceResponse,
    RejectedLogRecordListResponse,
)
from app.services import log_processing_service

router = APIRouter()


@router.post(
    "/evidence/{evidence_id}/process",
    response_model=ProcessEvidenceResponse,
    summary="Parse, validate, normalize, and classify logs from a stored evidence file",
)
def process_evidence(
    evidence_id: str,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ProcessEvidenceResponse:
    return log_processing_service.process_evidence_logs(
        db,
        evidence_id=evidence_id,
        settings=settings,
    )


@router.get(
    "/evidence/{evidence_id}/logs/runs",
    response_model=LogProcessingRunListResponse,
    summary="List log processing run history for an evidence file",
)
def list_evidence_runs(
    evidence_id: str,
    include_superseded: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> LogProcessingRunListResponse:
    return log_processing_service.list_evidence_runs(
        db,
        evidence_id=evidence_id,
        include_superseded=include_superseded,
    )


@router.get(
    "/cases/{case_id}/logs/runs",
    response_model=LogProcessingRunListResponse,
    summary="List log processing run history for an investigation case",
)
def list_case_runs(
    case_id: str,
    include_superseded: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> LogProcessingRunListResponse:
    return log_processing_service.list_case_runs(
        db,
        case_id=case_id,
        include_superseded=include_superseded,
    )


@router.get(
    "/cases/{case_id}/logs/events",
    response_model=NormalizedEventListResponse,
    summary="List normalized authentication and non-authentication log events for a case",
)
def list_case_events(
    case_id: str,
    evidence_id: str | None = Query(default=None, max_length=64),
    run_id: str | None = Query(default=None, max_length=64),
    event_category: Literal["all", "auth", "non_auth"] = Query(default="all"),
    outcome: str | None = Query(default=None, max_length=32),
    duplicate_status: Literal[
        "all",
        "unique",
        "exact_duplicate",
        "equivalent_duplicate",
        "conflict",
    ] = Query(default="all"),
    search: str | None = Query(default=None, max_length=200),
    include_superseded: bool = Query(default=False),
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> NormalizedEventListResponse:
    return log_processing_service.list_case_events(
        db,
        case_id=case_id,
        evidence_id=evidence_id,
        run_id=run_id,
        event_category=event_category,
        outcome=outcome,
        duplicate_status=duplicate_status,
        search=search,
        include_superseded=include_superseded,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/cases/{case_id}/logs/rejected",
    response_model=RejectedLogRecordListResponse,
    summary="List rejected/malformed log records captured during processing",
)
def list_case_rejected(
    case_id: str,
    evidence_id: str | None = Query(default=None, max_length=64),
    run_id: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=200),
    include_superseded: bool = Query(default=False),
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> RejectedLogRecordListResponse:
    return log_processing_service.list_case_rejected(
        db,
        case_id=case_id,
        evidence_id=evidence_id,
        run_id=run_id,
        search=search,
        include_superseded=include_superseded,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/cases/{case_id}/logs/conflicts",
    response_model=NormalizedEventListResponse,
    summary="List duplicate and conflict records detected during log processing",
)
def list_case_conflicts(
    case_id: str,
    evidence_id: str | None = Query(default=None, max_length=64),
    run_id: str | None = Query(default=None, max_length=64),
    duplicate_status: Literal[
        "all",
        "exact_duplicate",
        "equivalent_duplicate",
        "conflict",
    ] = Query(default="all"),
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> NormalizedEventListResponse:
    return log_processing_service.list_case_conflicts(
        db,
        case_id=case_id,
        evidence_id=evidence_id,
        run_id=run_id,
        duplicate_status=duplicate_status,
        page=page,
        page_size=page_size,
    )
