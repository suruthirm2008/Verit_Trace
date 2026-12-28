"""Read-only REST API routes for Phase 2 Module 6: Suspicious Activity Detection."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.schemas.detections import DetectionReportResponse, DetectionThresholds
from app.services import detection_service

router = APIRouter()


@router.get(
    "/cases/{case_id}/detections",
    response_model=DetectionReportResponse,
    summary="Run deterministic, explainable suspicious-activity detection on normalized case auth events",
)
def get_case_detections(
    case_id: str,
    severity: Literal["all", "high", "medium", "low", "info"] = Query(default="all"),
    rule_id: Literal[
        "all",
        "AUTH-R1",
        "AUTH-R2",
        "AUTH-R3",
        "AUTH-R4",
        "AUTH-R5",
        "AUTH-R6",
        "DQ-R1",
    ] = Query(default="all"),
    account: str | None = Query(default=None, max_length=128),
    source_ip: str | None = Query(default=None, max_length=45),
    evidence_id: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=200),
    include_superseded: bool = Query(default=False),
    # Configurable rule thresholds (validated bounds)
    failed_login_threshold: int = Query(default=3, ge=2, le=50),
    failed_login_window_minutes: int = Query(default=15, ge=1, le=1440),
    fail_then_success_min_failures: int = Query(default=2, ge=1, le=20),
    fail_then_success_window_minutes: int = Query(default=30, ge=1, le=1440),
    burst_threshold: int = Query(default=5, ge=3, le=100),
    burst_window_minutes: int = Query(default=10, ge=1, le=1440),
    multi_ip_threshold: int = Query(default=2, ge=2, le=20),
    multi_ip_window_minutes: int = Query(default=1440, ge=1, le=10080),
    multi_host_threshold: int = Query(default=2, ge=2, le=20),
    multi_host_window_minutes: int = Query(default=1440, ge=1, le=10080),
    shared_ip_account_threshold: int = Query(default=2, ge=2, le=20),
    shared_ip_window_minutes: int = Query(default=1440, ge=1, le=10080),
    db: Session = Depends(get_db),
) -> DetectionReportResponse:
    thresholds = DetectionThresholds(
        failed_login_threshold=failed_login_threshold,
        failed_login_window_minutes=failed_login_window_minutes,
        fail_then_success_min_failures=fail_then_success_min_failures,
        fail_then_success_window_minutes=fail_then_success_window_minutes,
        burst_threshold=burst_threshold,
        burst_window_minutes=burst_window_minutes,
        multi_ip_threshold=multi_ip_threshold,
        multi_ip_window_minutes=multi_ip_window_minutes,
        multi_host_threshold=multi_host_threshold,
        multi_host_window_minutes=multi_host_window_minutes,
        shared_ip_account_threshold=shared_ip_account_threshold,
        shared_ip_window_minutes=shared_ip_window_minutes,
    )
    return detection_service.get_case_detections(
        db,
        case_id=case_id,
        thresholds=thresholds,
        severity=severity,
        rule_id=rule_id,
        account=account,
        source_ip=source_ip,
        evidence_id=evidence_id,
        search=search,
        include_superseded=include_superseded,
    )
