"""REST API endpoints for Phase 1 Person 4: Evidence Integrity, History, and Manifests."""

from __future__ import annotations

import json
from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.database.session import get_db
from app.schemas.integrity import (
    CaseIntegrityVerifyResponse,
    EvidenceManifestResponse,
    IntegrityHistoryListResponse,
)
from app.services import integrity_service

router = APIRouter()


@router.post(
    "/cases/{case_id}/integrity/verify",
    response_model=CaseIntegrityVerifyResponse,
    summary="Verify SHA-256 integrity for all evidence files in a case",
)
def verify_case_evidence(
    case_id: str,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> CaseIntegrityVerifyResponse:
    return integrity_service.verify_case_integrity(
        db,
        case_id=case_id,
        settings=settings,
    )


@router.get(
    "/cases/{case_id}/integrity/history",
    response_model=IntegrityHistoryListResponse,
    summary="List preserved verification history records for an investigation case",
)
def list_case_integrity_history(
    case_id: str,
    evidence_id: str | None = Query(default=None, max_length=64),
    check_outcome: Literal["all", "verified", "mismatch", "missing", "inaccessible"] = Query(
        default="all"
    ),
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> IntegrityHistoryListResponse:
    return integrity_service.list_case_integrity_history(
        db,
        case_id=case_id,
        evidence_id=evidence_id,
        check_outcome=check_outcome,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/evidence/{evidence_id}/integrity/history",
    response_model=IntegrityHistoryListResponse,
    summary="List preserved verification history records for a single evidence artifact",
)
def list_evidence_integrity_history(
    evidence_id: str,
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> IntegrityHistoryListResponse:
    return integrity_service.list_evidence_integrity_history(
        db,
        evidence_id=evidence_id,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/cases/{case_id}/integrity/manifest",
    response_model=None,
    responses={
        200: {
            "model": EvidenceManifestResponse,
            "description": (
                "Returns an EvidenceManifestResponse JSON object when format=json, "
                "or a plain-text SHA256SUMS.txt manifest when format=sha256sums."
            ),
            "content": {
                "application/json": {},
                "text/plain": {
                    "schema": {"type": "string"},
                    "example": (
                        "f4656edbf00e9977dd8be4e38cd7c227244b596707d6bdfcf8a02ec05519f7b0  "
                        "auth_events_v1.csv\n"
                    ),
                },
            },
        }
    },
    summary="Generate or download a JSON or SHA256SUMS.txt evidence manifest for a case",
)
def get_case_manifest(
    case_id: str,
    format: Literal["json", "sha256sums"] = Query(default="json"),
    download: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> Response:
    short_case = case_id[:8]
    if format == "sha256sums":
        content = integrity_service.render_sha256sums_manifest(
            db,
            case_id=case_id,
            record_export_activity=download,
        )
        headers = {
            "X-Manifest-Hash-Source": "recorded_sha256",
        }
        if download:
            headers["Content-Disposition"] = (
                f'attachment; filename="case-{short_case}-SHA256SUMS.txt"'
            )
        return Response(
            content=content,
            media_type="text/plain; charset=utf-8",
            headers=headers,
        )

    manifest = integrity_service.generate_case_manifest(
        db,
        case_id=case_id,
        record_export_activity=download,
        export_format="json",
    )
    if download:
        pretty_json = json.dumps(manifest.model_dump(mode="json"), indent=2, ensure_ascii=False)
        return Response(
            content=pretty_json + "\n",
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="case-{short_case}-manifest.json"',
                "X-Manifest-Hash-Source": "recorded_sha256",
            },
        )
    return Response(
        content=manifest.model_dump_json(),
        media_type="application/json; charset=utf-8",
        headers={"X-Manifest-Hash-Source": "recorded_sha256"},
    )
