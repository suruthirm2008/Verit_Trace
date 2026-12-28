"""Investigation case management REST endpoints."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.schemas.case import (
    CaseCreateRequest,
    CaseListResponse,
    CaseResponse,
    CaseSortByLiteral,
    CaseUpdateRequest,
    SortOrderLiteral,
)
from app.services import case_service

router = APIRouter(prefix="/cases")


@router.post(
    "",
    response_model=CaseResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new investigation case",
)
def create_case(
    payload: CaseCreateRequest,
    db: Session = Depends(get_db),
) -> CaseResponse:
    return case_service.create_case(db, payload)


@router.get(
    "",
    response_model=CaseListResponse,
    summary="List investigation cases with search, filter, sorting, and pagination",
)
def list_cases(
    search: str | None = Query(default=None, max_length=200),
    case_status: Literal["all", "active", "closed", "archived"] | None = Query(
        default=None,
        alias="status",
    ),
    sort_by: CaseSortByLiteral = Query(default="updated_at"),
    sort_order: SortOrderLiteral = Query(default="desc"),
    page: int | None = Query(default=None, ge=1, le=10000),
    page_size: int | None = Query(default=None, ge=1, le=100),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> CaseListResponse:
    return case_service.list_cases(
        db,
        search=search,
        status=case_status,
        sort_by=sort_by,
        sort_order=sort_order,
        page=page,
        page_size=page_size,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{case_id}",
    response_model=CaseResponse,
    summary="Get details for a specific investigation case",
)
def get_case(
    case_id: str,
    db: Session = Depends(get_db),
) -> CaseResponse:
    return case_service.get_case(db, case_id)


@router.put(
    "/{case_id}",
    response_model=CaseResponse,
    summary="Update an investigation case",
)
def update_case(
    case_id: str,
    payload: CaseUpdateRequest,
    db: Session = Depends(get_db),
) -> CaseResponse:
    return case_service.update_case(db, case_id, payload)


@router.patch(
    "/{case_id}/archive",
    response_model=CaseResponse,
    summary="Archive a case while preserving all linked evidence records",
)
def archive_case(
    case_id: str,
    db: Session = Depends(get_db),
) -> CaseResponse:
    return case_service.archive_case(db, case_id)
