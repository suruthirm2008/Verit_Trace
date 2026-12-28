"""Evidence upload, metadata listing, and SHA-256 verification endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.database.session import get_db
from app.schemas.evidence import (
    BatchEvidenceUploadResponse,
    EvidenceListResponse,
    EvidenceResponse,
    EvidenceVerificationResponse,
)
from app.services import evidence_service

router = APIRouter()


@router.post(
    "/cases/{case_id}/evidence",
    response_model=EvidenceResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload CSV or JSON evidence file for an investigation case",
)
async def upload_evidence(
    case_id: str,
    file: UploadFile = File(..., description="CSV (.csv) or JSON (.json) evidence file."),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> EvidenceResponse:
    return await evidence_service.upload_evidence(
        db,
        case_id=case_id,
        upload_file=file,
        settings=settings,
    )


@router.post(
    "/cases/{case_id}/evidence/batch",
    response_model=BatchEvidenceUploadResponse,
    summary="Upload up to 20 CSV or JSON evidence files with per-file duplicate and validation results",
)
async def upload_evidence_batch(
    case_id: str,
    files: list[UploadFile] = File(
        ...,
        description="Between 1 and 20 CSV (.csv) or JSON (.json) evidence files.",
    ),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> BatchEvidenceUploadResponse:
    return await evidence_service.upload_evidence_batch(
        db,
        case_id=case_id,
        upload_files=files,
        settings=settings,
    )


@router.get(
    "/cases/{case_id}/evidence",
    response_model=EvidenceListResponse,
    summary="List evidence records linked to a specific case",
)
def list_case_evidence(
    case_id: str,
    db: Session = Depends(get_db),
) -> EvidenceListResponse:
    return evidence_service.list_case_evidence(db, case_id)


@router.get(
    "/evidence",
    response_model=EvidenceListResponse,
    summary="List all evidence records with optional filtering",
)
def list_all_evidence(
    case_id: str | None = Query(default=None, max_length=64),
    file_type: str | None = Query(default=None, max_length=16),
    integrity_status: str | None = Query(default=None, max_length=32),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> EvidenceListResponse:
    return evidence_service.list_evidence(
        db,
        case_id=case_id,
        file_type=file_type,
        integrity_status=integrity_status,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/evidence/{evidence_id}",
    response_model=EvidenceResponse,
    summary="Get metadata for a single evidence record",
)
def get_evidence(
    evidence_id: str,
    db: Session = Depends(get_db),
) -> EvidenceResponse:
    return evidence_service.get_evidence(db, evidence_id)


@router.post(
    "/evidence/{evidence_id}/verify",
    response_model=EvidenceVerificationResponse,
    summary="Recalculate SHA-256 hash and verify integrity of stored evidence",
)
def verify_evidence(
    evidence_id: str,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> EvidenceVerificationResponse:
    return evidence_service.verify_evidence_integrity(
        db,
        evidence_id=evidence_id,
        settings=settings,
    )
