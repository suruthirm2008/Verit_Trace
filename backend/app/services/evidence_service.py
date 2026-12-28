"""Service layer for safe evidence ingestion, metadata listing, and SHA-256 verification."""

from __future__ import annotations

import logging
import uuid
from pathlib import Path

from fastapi import UploadFile
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.core.config import Settings
from app.core.exceptions import (
    AppError,
    ConflictError,
    PayloadTooLargeError,
    ResourceNotFoundError,
    StorageError,
    ValidationError,
)
from app.models.case import CaseStatus, InvestigationCase
from app.models.evidence import Evidence, IntegrityStatus
from app.schemas.evidence import (
    BatchEvidenceItemResult,
    BatchEvidenceUploadResponse,
    EvidenceListResponse,
    EvidenceResponse,
    EvidenceVerificationResponse,
)
from app.services.activity_service import log_activity
from app.services.case_service import get_case_entity
from app.utils.file_validation import (
    sanitize_display_filename,
    validate_evidence_content,
    validate_extension,
)
from app.utils.hashing import compute_sha256_bytes, compute_sha256_file
from app.utils.storage import (
    build_storage_reference,
    generate_stored_filename,
    resolve_evidence_path,
    write_evidence_file,
)
from app.utils.time_utils import utc_now

logger = logging.getLogger(__name__)

_READ_CHUNK_SIZE = 65536
MAX_BATCH_UPLOAD_FILES = 20


class _DuplicateEvidenceError(ConflictError):
    """Internal error carrying duplicate metadata within the same investigation case."""

    def __init__(self, existing: Evidence, sha256_hash: str, file_size: int) -> None:
        self.existing = existing
        self.sha256_hash = sha256_hash
        self.file_size = file_size
        super().__init__(
            f"Duplicate file detected in this case: '{existing.original_filename}' "
            f"already has identical SHA-256 ({sha256_hash[:16]}...).",
            error_code="duplicate_evidence",
        )


def serialize_evidence(record: Evidence) -> EvidenceResponse:
    """Convert an Evidence ORM instance to a safe API response schema."""
    return EvidenceResponse(
        id=record.id,
        case_id=record.case_id,
        case_title=record.case.title if record.case else None,
        original_filename=record.original_filename,
        file_type=record.file_type,  # type: ignore[arg-type]
        file_size=record.file_size,
        sha256_hash=record.sha256_hash,
        storage_reference=record.storage_reference,
        integrity_status=record.integrity_status,  # type: ignore[arg-type]
        uploaded_at=record.uploaded_at,
        last_verified_at=record.last_verified_at,
    )


async def _read_bounded_upload(upload_file: UploadFile, max_bytes: int) -> bytes:
    """Read an uploaded file stream while enforcing a strict byte limit."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload_file.read(_READ_CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise PayloadTooLargeError(
                f"Evidence file exceeds the maximum allowed size of {max_bytes // (1024 * 1024)} MB."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _find_duplicate_in_case(
    db: Session,
    *,
    case_id: str,
    sha256_hash: str,
) -> Evidence | None:
    """Return an existing Evidence record in the same case with identical SHA-256."""
    return db.scalar(
        select(Evidence).where(
            Evidence.case_id == case_id,
            Evidence.sha256_hash == sha256_hash,
        )
    )


async def _ingest_single_upload_for_case(
    db: Session,
    *,
    case: InvestigationCase,
    upload_file: UploadFile,
    settings: Settings,
) -> tuple[EvidenceResponse, str]:
    """Validate, check within-case duplicate SHA-256, store bytes, and persist metadata.

    Returns (EvidenceResponse, display_name).
    """
    display_name = sanitize_display_filename(upload_file.filename)
    extension, file_type = validate_extension(display_name)
    raw_bytes = await _read_bounded_upload(upload_file, settings.max_upload_size_bytes)
    validate_evidence_content(raw_bytes, file_type)

    sha256_hash = compute_sha256_bytes(raw_bytes)
    existing = _find_duplicate_in_case(db, case_id=case.id, sha256_hash=sha256_hash)
    if existing is not None:
        raise _DuplicateEvidenceError(existing, sha256_hash, len(raw_bytes))

    evidence_id = str(uuid.uuid4())
    stored_filename = generate_stored_filename(extension)
    storage_reference = build_storage_reference(case.id, evidence_id)

    stored_path: Path = write_evidence_file(
        settings.evidence_storage_dir,
        case.id,
        evidence_id,
        stored_filename,
        raw_bytes,
    )

    # Immediately confirm written bytes match the recorded SHA-256 digest
    verified_digest = compute_sha256_file(stored_path)
    if verified_digest != sha256_hash:
        try:
            stored_path.unlink(missing_ok=True)
            stored_path.parent.rmdir()
        except OSError:
            pass
        raise StorageError(
            "Post-write SHA-256 verification failed. Evidence record was not finalized."
        )

    now = utc_now()
    evidence = Evidence(
        id=evidence_id,
        case_id=case.id,
        original_filename=display_name,
        stored_filename=stored_filename,
        file_type=file_type,
        file_size=len(raw_bytes),
        sha256_hash=sha256_hash,
        storage_reference=storage_reference,
        integrity_status=IntegrityStatus.VERIFIED.value,
        uploaded_at=now,
        last_verified_at=now,
    )

    try:
        db.add(evidence)
        db.flush()

        case.updated_at = now
        log_activity(
            db,
            case_id=case.id,
            evidence_id=evidence.id,
            action="evidence.uploaded",
            details=(
                f"Uploaded {file_type.upper()} evidence '{display_name}' ({len(raw_bytes)} bytes) "
                f"with SHA-256 {sha256_hash[:16]}...; post-write hash matched."
            ),
        )
        db.commit()
        db.refresh(evidence)
    except Exception:
        db.rollback()
        # Clean up newly created orphan file only if DB commit failed during upload
        try:
            stored_path.unlink(missing_ok=True)
            stored_path.parent.rmdir()
        except OSError:
            pass
        raise

    evidence.case = case
    return serialize_evidence(evidence), display_name


async def upload_evidence(
    db: Session,
    *,
    case_id: str,
    upload_file: UploadFile,
    settings: Settings,
) -> EvidenceResponse:
    """Validate, hash, store, and record a single CSV or JSON evidence file."""
    case = get_case_entity(db, case_id)
    if case.status == CaseStatus.ARCHIVED.value:
        raise ConflictError(
            "Cannot upload new evidence to an archived case. Restore or create an active case instead."
        )

    response, _ = await _ingest_single_upload_for_case(
        db,
        case=case,
        upload_file=upload_file,
        settings=settings,
    )
    return response


async def upload_evidence_batch(
    db: Session,
    *,
    case_id: str,
    upload_files: list[UploadFile],
    settings: Settings,
) -> BatchEvidenceUploadResponse:
    """Upload up to 20 CSV or JSON files with per-file partial success and duplicate checks."""
    case = get_case_entity(db, case_id)
    if case.status == CaseStatus.ARCHIVED.value:
        raise ConflictError(
            "Cannot upload new evidence to an archived case. Restore or create an active case instead."
        )

    if not upload_files:
        raise ValidationError("Select at least one CSV or JSON file to upload.")
    if len(upload_files) > MAX_BATCH_UPLOAD_FILES:
        raise ValidationError(
            f"Batch upload is limited to {MAX_BATCH_UPLOAD_FILES} files per request."
        )

    results: list[BatchEvidenceItemResult] = []
    uploaded_count = 0
    duplicate_count = 0
    failed_count = 0

    for item in upload_files:
        fallback_name = "(unnamed file)"
        if item.filename:
            try:
                fallback_name = sanitize_display_filename(item.filename)
            except AppError:
                fallback_name = item.filename[:200]

        try:
            evidence_resp, display_name = await _ingest_single_upload_for_case(
                db,
                case=case,
                upload_file=item,
                settings=settings,
            )
            uploaded_count += 1
            results.append(
                BatchEvidenceItemResult(
                    original_filename=display_name,
                    status="uploaded",
                    file_size=evidence_resp.file_size,
                    sha256_hash=evidence_resp.sha256_hash,
                    message=(
                        f"Stored and verified SHA-256 ({evidence_resp.sha256_hash[:12]}...)."
                    ),
                    evidence=evidence_resp,
                )
            )
        except _DuplicateEvidenceError as dup:
            duplicate_count += 1
            results.append(
                BatchEvidenceItemResult(
                    original_filename=fallback_name,
                    status="duplicate",
                    file_size=dup.file_size,
                    sha256_hash=dup.sha256_hash,
                    error_code=dup.error_code,
                    message=dup.message,
                    existing_evidence_id=dup.existing.id,
                    existing_original_filename=dup.existing.original_filename,
                )
            )
        except StorageError as err:
            db.rollback()
            failed_count += 1
            results.append(
                BatchEvidenceItemResult(
                    original_filename=fallback_name,
                    status="failed",
                    error_code=err.error_code,
                    message=err.message,
                )
            )
        except AppError as err:
            failed_count += 1
            results.append(
                BatchEvidenceItemResult(
                    original_filename=fallback_name,
                    status="rejected",
                    error_code=err.error_code,
                    message=err.message,
                )
            )
        except Exception as exc:
            db.rollback()
            logger.exception("Unexpected error during batch upload for '%s': %s", fallback_name, type(exc).__name__)
            failed_count += 1
            results.append(
                BatchEvidenceItemResult(
                    original_filename=fallback_name,
                    status="failed",
                    error_code="upload_failed",
                    message="An unexpected error occurred while storing this file.",
                )
            )

    return BatchEvidenceUploadResponse(
        case_id=case.id,
        total_files=len(upload_files),
        uploaded_count=uploaded_count,
        duplicate_count=duplicate_count,
        failed_count=failed_count,
        results=results,
    )


def list_evidence(
    db: Session,
    *,
    case_id: str | None = None,
    file_type: str | None = None,
    integrity_status: str | None = None,
    search: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> EvidenceListResponse:
    """List evidence records across all cases or scoped to a single case."""
    filters = []
    if case_id:
        filters.append(Evidence.case_id == case_id)
    if file_type and file_type != "all":
        filters.append(Evidence.file_type == file_type.lower())
    if integrity_status and integrity_status != "all":
        filters.append(Evidence.integrity_status == integrity_status.lower())
    if search:
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                Evidence.original_filename.ilike(pattern),
                Evidence.sha256_hash.ilike(pattern),
                Evidence.id.ilike(pattern),
                Evidence.storage_reference.ilike(pattern),
            )
        )

    total_stmt = select(func.count(Evidence.id))
    query_stmt = (
        select(Evidence)
        .options(joinedload(Evidence.case))
        .order_by(Evidence.uploaded_at.desc())
        .limit(limit)
        .offset(offset)
    )
    if filters:
        total_stmt = total_stmt.where(*filters)
        query_stmt = query_stmt.where(*filters)

    total = db.scalar(total_stmt) or 0
    rows = db.scalars(query_stmt).unique().all()

    return EvidenceListResponse(
        items=[serialize_evidence(row) for row in rows],
        total=total,
    )


def list_case_evidence(db: Session, case_id: str) -> EvidenceListResponse:
    """List evidence records associated with a specific case (verifies case exists)."""
    get_case_entity(db, case_id)
    return list_evidence(db, case_id=case_id)


def get_evidence(db: Session, evidence_id: str) -> EvidenceResponse:
    """Fetch metadata for a single evidence item or raise 404."""
    record = db.scalar(
        select(Evidence)
        .options(joinedload(Evidence.case))
        .where(Evidence.id == evidence_id)
    )
    if record is None:
        raise ResourceNotFoundError(f"Evidence record '{evidence_id}' was not found.")
    return serialize_evidence(record)


def verify_evidence_integrity(
    db: Session,
    *,
    evidence_id: str,
    settings: Settings,
) -> EvidenceVerificationResponse:
    """Delegate single-file SHA-256 verification to integrity_service (preserving history)."""
    from app.services.integrity_service import verify_single_evidence

    return verify_single_evidence(
        db,
        evidence_id=evidence_id,
        settings=settings,
        trigger_source="single_verify",
    )
