"""Read-only REST API routes for Phase 2 Module 7: Event Correlation."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.schemas.correlation import CorrelationReportResponse, CorrelationThresholds
from app.services import correlation_service

router = APIRouter()


@router.get(
    "/cases/{case_id}/correlations",
    response_model=CorrelationReportResponse,
    summary="Correlate normalized auth, file-access, network, and integrity-check events for a case",
)
def get_case_correlations(
    case_id: str,
    confidence_tier: Literal[
        "all",
        "directly_observed",
        "possible_review",
        "weak_ambiguous",
        "contradictory_or_missing",
    ] = Query(default="all"),
    rule_id: Literal[
        "all",
        "CORR-R1",
        "CORR-R2",
        "CORR-R3",
        "CORR-R4",
        "CORR-R5",
        "CORR-R6",
        "CORR-R7",
        "CORR-DQ",
    ] = Query(default="all"),
    account: str | None = Query(default=None, max_length=128),
    source_ip: str | None = Query(default=None, max_length=45),
    host: str | None = Query(default=None, max_length=128),
    resource: str | None = Query(default=None, max_length=255),
    evidence_id: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=200),
    include_superseded: bool = Query(default=False),
    include_contextual_markers: bool = Query(default=False),
    # Configurable bounded time windows
    resource_window_minutes: int = Query(default=60, ge=1, le=1440),
    session_window_minutes: int = Query(default=120, ge=1, le=1440),
    failed_auth_window_minutes: int = Query(default=30, ge=1, le=1440),
    network_window_minutes: int = Query(default=30, ge=1, le=1440),
    ip_reference_window_minutes: int = Query(default=1440, ge=1, le=10080),
    max_group_span_minutes: int = Query(default=240, ge=1, le=1440),
    db: Session = Depends(get_db),
) -> CorrelationReportResponse:
    thresholds = CorrelationThresholds(
        resource_window_minutes=resource_window_minutes,
        session_window_minutes=session_window_minutes,
        failed_auth_window_minutes=failed_auth_window_minutes,
        network_window_minutes=network_window_minutes,
        ip_reference_window_minutes=ip_reference_window_minutes,
        max_group_span_minutes=max_group_span_minutes,
    )
    return correlation_service.get_case_correlations(
        db,
        case_id=case_id,
        thresholds=thresholds,
        confidence_tier=confidence_tier,
        rule_id=rule_id,
        account=account,
        source_ip=source_ip,
        host=host,
        resource=resource,
        evidence_id=evidence_id,
        search=search,
        include_superseded=include_superseded,
        include_contextual_markers=include_contextual_markers,
    )
