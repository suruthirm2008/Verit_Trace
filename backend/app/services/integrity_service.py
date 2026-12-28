"""Service layer for Phase 1 Person 4: Evidence Integrity, History, and Manifests."""

from __future__ import annotations

import json
import math
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import ResourceNotFoundError, StorageError
from app.models.evidence import Evidence, IntegrityStatus
from app.models.integrity import IntegrityCheckOutcome, IntegrityCheckRecord
from app.schemas.evidence import EvidenceVerificationResponse
from app.schemas.integrity import (
    CaseIntegrityVerifyResponse,
    EvidenceManifestResponse,
    IntegrityHistoryItemResponse,
    IntegrityHistoryListResponse,
    ManifestCaseMetadata,
    ManifestEvidenceItem,
    ManifestIntegritySummary,
)
from app.services.activity_service import log_activity
from app.services.case_service import get_case_entity
from app.utils.hashing import compute_sha256_bytes, compute_sha256_file
from app.utils.storage import resolve_evidence_path
from app.utils.time_utils import utc_now


def _serialize_history_item(row: IntegrityCheckRecord) -> IntegrityHistoryItemResponse:
    return IntegrityHistoryItemResponse(
        id=row.id,
        case_id=row.case_id,
        evidence_id=row.evidence_id,
        original_filename=row.original_filename,
        recorded_sha256=row.recorded_sha256,
        computed_sha256=row.computed_sha256,
        matches=row.matches,
        check_outcome=row.check_outcome,  # type: ignore[arg-type]
        trigger_source=row.trigger_source,  # type: ignore[arg-type]
        details=row.details,
        checked_at=row.checked_at,
    )


def _execute_verification_for_record(
    db: Session,
    *,
    record: Evidence,
    settings: Settings,
    trigger_source: str,
) -> EvidenceVerificationResponse:
    """Verify one Evidence record read-only via SHA-256 and append immutable history."""
    checked_at = utc_now()
    computed_sha256: str | None = None
    matches = False

    try:
        target_path = resolve_evidence_path(
            settings.evidence_storage_dir,
            record.case_id,
            record.id,
            record.stored_filename,
        )
        file_exists = target_path.exists()
        is_regular_file = target_path.is_file() if file_exists else False
    except (StorageError, OSError):
        check_outcome = IntegrityCheckOutcome.INACCESSIBLE.value
        if record.integrity_status != IntegrityStatus.MISMATCH.value:
            record.integrity_status = IntegrityStatus.UNVERIFIED.value
        action = "evidence.verified_failed"
        message = (
            "Integrity check could not read stored file: vault location is inaccessible."
        )
        details = (
            f"Verification error for '{record.original_filename}' ({trigger_source}): "
            "stored evidence path is inaccessible."
        )
    else:
        if not file_exists:
            check_outcome = IntegrityCheckOutcome.MISSING.value
            record.integrity_status = IntegrityStatus.MISSING.value
            action = "evidence.verified_failed"
            message = "Integrity check failed: stored evidence file is missing from the vault."
            details = (
                f"Integrity check failed for '{record.original_filename}' ({trigger_source}): "
                "stored file missing from vault."
            )
        elif not is_regular_file:
            check_outcome = IntegrityCheckOutcome.INACCESSIBLE.value
            if record.integrity_status != IntegrityStatus.MISMATCH.value:
                record.integrity_status = IntegrityStatus.UNVERIFIED.value
            action = "evidence.verified_failed"
            message = (
                "Integrity check failed: vault entry is not a readable regular file."
            )
            details = (
                f"Verification error for '{record.original_filename}' ({trigger_source}): "
                "stored evidence entry is not a regular file."
            )
        else:
            try:
                computed_sha256 = compute_sha256_file(target_path)
            except OSError as exc:
                check_outcome = IntegrityCheckOutcome.INACCESSIBLE.value
                if record.integrity_status != IntegrityStatus.MISMATCH.value:
                    record.integrity_status = IntegrityStatus.UNVERIFIED.value
                action = "evidence.verified_failed"
                message = (
                    "Integrity check could not read stored evidence file due to a filesystem error."
                )
                details = (
                    f"Verification read failure for '{record.original_filename}' ({trigger_source}): "
                    f"{type(exc).__name__}."
                )
            else:
                matches = computed_sha256 == record.sha256_hash
                record.last_verified_at = checked_at
                if matches:
                    check_outcome = IntegrityCheckOutcome.VERIFIED.value
                    record.integrity_status = IntegrityStatus.VERIFIED.value
                    action = "evidence.verified_ok"
                    message = (
                        "Integrity verified: recalculated SHA-256 matches the recorded hash."
                    )
                    details = (
                        f"Verified SHA-256 for '{record.original_filename}' ({trigger_source}) "
                        f"({computed_sha256[:16]}...). Hash matches original record."
                    )
                else:
                    check_outcome = IntegrityCheckOutcome.MISMATCH.value
                    record.integrity_status = IntegrityStatus.MISMATCH.value
                    action = "evidence.verified_failed"
                    message = (
                        "Integrity check failed: recalculated SHA-256 does NOT match the recorded hash. "
                        "The stored file may have been altered or corrupted."
                    )
                    details = (
                        f"INTEGRITY FAILURE for '{record.original_filename}' ({trigger_source}): "
                        f"expected {record.sha256_hash[:16]}..., got {computed_sha256[:16]}...."
                    )

    check_id = str(uuid.uuid4())
    history_entry = IntegrityCheckRecord(
        id=check_id,
        case_id=record.case_id,
        evidence_id=record.id,
        original_filename=record.original_filename,
        recorded_sha256=record.sha256_hash,
        computed_sha256=computed_sha256,
        matches=matches,
        check_outcome=check_outcome,
        trigger_source=trigger_source,
        details=details,
        checked_at=checked_at,
    )
    db.add(history_entry)
    log_activity(
        db,
        case_id=record.case_id,
        evidence_id=record.id,
        action=action,
        details=details,
    )

    return EvidenceVerificationResponse(
        check_id=check_id,
        evidence_id=record.id,
        case_id=record.case_id,
        original_filename=record.original_filename,
        recorded_sha256=record.sha256_hash,
        computed_sha256=computed_sha256,
        matches=matches,
        integrity_status=record.integrity_status,  # type: ignore[arg-type]
        check_outcome=check_outcome,  # type: ignore[arg-type]
        checked_at=checked_at,
        message=message,
    )


def verify_single_evidence(
    db: Session,
    *,
    evidence_id: str,
    settings: Settings,
    trigger_source: str = "single_verify",
) -> EvidenceVerificationResponse:
    """Verify one evidence artifact and persist an immutable history check row."""
    record = db.get(Evidence, evidence_id)
    if record is None:
        raise ResourceNotFoundError(f"Evidence record '{evidence_id}' was not found.")

    response = _execute_verification_for_record(
        db,
        record=record,
        settings=settings,
        trigger_source=trigger_source,
    )
    db.commit()
    return response


def verify_case_integrity(
    db: Session,
    *,
    case_id: str,
    settings: Settings,
) -> CaseIntegrityVerifyResponse:
    """Verify every evidence artifact linked to a case and record full history."""
    case = get_case_entity(db, case_id)
    records = db.scalars(
        select(Evidence)
        .where(Evidence.case_id == case.id)
        .order_by(Evidence.uploaded_at.asc(), Evidence.id.asc())
    ).all()

    checked_at = utc_now()
    items: list[EvidenceVerificationResponse] = []
    verified_count = 0
    mismatch_count = 0
    missing_count = 0
    inaccessible_count = 0

    for record in records:
        res = _execute_verification_for_record(
            db,
            record=record,
            settings=settings,
            trigger_source="case_batch_verify",
        )
        items.append(res)
        if res.check_outcome == IntegrityCheckOutcome.VERIFIED.value:
            verified_count += 1
        elif res.check_outcome == IntegrityCheckOutcome.MISMATCH.value:
            mismatch_count += 1
        elif res.check_outcome == IntegrityCheckOutcome.MISSING.value:
            missing_count += 1
        else:
            inaccessible_count += 1

    log_activity(
        db,
        case_id=case.id,
        action="integrity.case_verified",
        details=(
            f"Verified all evidence for case '{case.title}': {len(items)} checked "
            f"({verified_count} verified, {mismatch_count} mismatch, "
            f"{missing_count} missing, {inaccessible_count} inaccessible)."
        ),
    )
    db.commit()

    return CaseIntegrityVerifyResponse(
        case_id=case.id,
        case_title=case.title,
        checked_at=checked_at,
        total_checked=len(items),
        verified_count=verified_count,
        mismatch_count=mismatch_count,
        missing_count=missing_count,
        inaccessible_count=inaccessible_count,
        items=items,
    )


def list_evidence_integrity_history(
    db: Session,
    *,
    evidence_id: str,
    page: int = 1,
    page_size: int = 50,
) -> IntegrityHistoryListResponse:
    """Return preserved verification history for a single evidence artifact."""
    record = db.get(Evidence, evidence_id)
    if record is None:
        raise ResourceNotFoundError(f"Evidence record '{evidence_id}' was not found.")

    total = (
        db.scalar(
            select(func.count(IntegrityCheckRecord.id)).where(
                IntegrityCheckRecord.evidence_id == evidence_id
            )
        )
        or 0
    )
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = db.scalars(
        select(IntegrityCheckRecord)
        .where(IntegrityCheckRecord.evidence_id == evidence_id)
        .order_by(IntegrityCheckRecord.checked_at.desc(), IntegrityCheckRecord.id.desc())
        .limit(page_size)
        .offset(offset)
    ).all()

    return IntegrityHistoryListResponse(
        items=[_serialize_history_item(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def list_case_integrity_history(
    db: Session,
    *,
    case_id: str,
    evidence_id: str | None = None,
    check_outcome: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> IntegrityHistoryListResponse:
    """Return preserved verification history across a case, with optional filters."""
    get_case_entity(db, case_id)

    filters = [IntegrityCheckRecord.case_id == case_id]
    if evidence_id:
        filters.append(IntegrityCheckRecord.evidence_id == evidence_id)
    if check_outcome and check_outcome != "all":
        filters.append(IntegrityCheckRecord.check_outcome == check_outcome)

    total = (
        db.scalar(select(func.count(IntegrityCheckRecord.id)).where(*filters))
        or 0
    )
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = db.scalars(
        select(IntegrityCheckRecord)
        .where(*filters)
        .order_by(IntegrityCheckRecord.checked_at.desc(), IntegrityCheckRecord.id.desc())
        .limit(page_size)
        .offset(offset)
    ).all()

    return IntegrityHistoryListResponse(
        items=[_serialize_history_item(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def _get_latest_check_per_evidence(
    db: Session,
    evidence_ids: list[str],
) -> dict[str, IntegrityCheckRecord]:
    """Fetch the most recent recorded verification attempt per evidence ID."""
    if not evidence_ids:
        return {}

    ranked = (
        select(
            IntegrityCheckRecord.id,
            func.row_number()
            .over(
                partition_by=IntegrityCheckRecord.evidence_id,
                order_by=(
                    IntegrityCheckRecord.checked_at.desc(),
                    IntegrityCheckRecord.id.desc(),
                ),
            )
            .label("rn"),
        )
        .where(IntegrityCheckRecord.evidence_id.in_(evidence_ids))
        .subquery()
    )

    rows = db.scalars(
        select(IntegrityCheckRecord)
        .join(ranked, IntegrityCheckRecord.id == ranked.c.id)
        .where(ranked.c.rn == 1)
    ).all()
    return {row.evidence_id: row for row in rows}


def generate_case_manifest(
    db: Session,
    *,
    case_id: str,
    record_export_activity: bool = False,
    export_format: str = "json",
) -> EvidenceManifestResponse:
    """Build a deterministic JSON evidence manifest for a case.

    Read-only with respect to evidence state: never alters integrity_status
    or creates synthetic verification rows.
    """
    case = get_case_entity(db, case_id)
    records = db.scalars(
        select(Evidence)
        .where(Evidence.case_id == case.id)
        .order_by(Evidence.uploaded_at.asc(), Evidence.id.asc())
    ).all()

    latest_checks = _get_latest_check_per_evidence(db, [r.id for r in records])

    verified = sum(1 for r in records if r.integrity_status == IntegrityStatus.VERIFIED.value)
    mismatch = sum(1 for r in records if r.integrity_status == IntegrityStatus.MISMATCH.value)
    missing = sum(1 for r in records if r.integrity_status == IntegrityStatus.MISSING.value)
    unverified = sum(1 for r in records if r.integrity_status == IntegrityStatus.UNVERIFIED.value)

    manifest_items: list[ManifestEvidenceItem] = []
    for r in records:
        latest = latest_checks.get(r.id)
        manifest_items.append(
            ManifestEvidenceItem(
                evidence_id=r.id,
                original_filename=r.original_filename,
                file_type=r.file_type,  # type: ignore[arg-type]
                file_size=r.file_size,
                recorded_sha256=r.sha256_hash,
                storage_reference=r.storage_reference,
                integrity_status=r.integrity_status,  # type: ignore[arg-type]
                uploaded_at=r.uploaded_at,
                last_verified_at=r.last_verified_at,
                latest_check_id=latest.id if latest else None,
                latest_check_outcome=latest.check_outcome if latest else None,  # type: ignore[arg-type]
                latest_verified_sha256=latest.computed_sha256 if latest else None,
                latest_checked_at=latest.checked_at if latest else None,
            )
        )

    canonical_items_json = json.dumps(
        [item.model_dump(mode="json") for item in manifest_items],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    manifest_sha256 = compute_sha256_bytes(canonical_items_json)

    if record_export_activity:
        log_activity(
            db,
            case_id=case.id,
            action="integrity.manifest_exported",
            details=(
                f"Exported {export_format.upper()} evidence manifest for case '{case.title}' "
                f"covering {len(manifest_items)} evidence record(s) (manifest SHA-256: {manifest_sha256[:16]}...)."
            ),
        )
        db.commit()

    return EvidenceManifestResponse(
        generated_at=utc_now(),
        case=ManifestCaseMetadata(
            id=case.id,
            title=case.title,
            status=case.status,  # type: ignore[arg-type]
            description=case.description,
            investigation_scope=case.investigation_scope,
            source_information=case.source_information,
            created_at=case.created_at,
            updated_at=case.updated_at,
        ),
        integrity_summary=ManifestIntegritySummary(
            total_evidence=len(records),
            verified=verified,
            mismatch=mismatch,
            missing=missing,
            unverified=unverified,
        ),
        evidence_items=manifest_items,
        manifest_sha256=manifest_sha256,
    )


def render_sha256sums_manifest(
    db: Session,
    *,
    case_id: str,
    record_export_activity: bool = False,
) -> str:
    """Render standard `<sha256>  <filename>` lines using recorded upload-time hashes."""
    manifest = generate_case_manifest(
        db,
        case_id=case_id,
        record_export_activity=record_export_activity,
        export_format="sha256sums",
    )
    if not manifest.evidence_items:
        return ""
    lines = [
        f"{item.recorded_sha256}  {item.original_filename}"
        for item in manifest.evidence_items
    ]
    return "\n".join(lines) + "\n"
