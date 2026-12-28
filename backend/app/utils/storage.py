"""Safe isolated filesystem storage for uploaded evidence files.

Files are saved under:
    storage/evidence/{case_id}/{evidence_id}/{generated_uuid}{ext}

Original user-supplied filenames are never used on disk, existing files are
never overwritten (exclusive creation), and resolved paths are always checked
to stay within the configured evidence storage root.
"""

from __future__ import annotations

import uuid
from pathlib import Path

from app.core.exceptions import StorageError, ValidationError

_UUID_VERSION = 4


def _validate_identifier(value: str, label: str) -> str:
    """Validate that an identifier used in a vault path is a canonical UUID."""
    try:
        parsed = uuid.UUID(value)
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValidationError(f"Invalid {label} identifier format.") from exc
    return str(parsed)


def build_storage_reference(case_id: str, evidence_id: str) -> str:
    """Return an opaque logical storage reference safe to expose in APIs."""
    safe_case_id = _validate_identifier(case_id, "case")
    safe_evidence_id = _validate_identifier(evidence_id, "evidence")
    return f"vault://evidence/{safe_case_id}/{safe_evidence_id}"


def generate_stored_filename(extension: str) -> str:
    """Generate a non-guessable, safe storage filename preserving lowercase ext."""
    if extension not in {".csv", ".json"}:
        raise ValidationError("Unsupported file extension for vault storage.")
    return f"{uuid.uuid4()}{extension}"


def resolve_evidence_path(
    base_dir: Path,
    case_id: str,
    evidence_id: str,
    stored_filename: str,
) -> Path:
    """Resolve and strictly confine an evidence file path inside base_dir."""
    safe_case_id = _validate_identifier(case_id, "case")
    safe_evidence_id = _validate_identifier(evidence_id, "evidence")

    # Reject any directory components inside stored_filename
    if Path(stored_filename).name != stored_filename or "/" in stored_filename or "\\" in stored_filename:
        raise StorageError("Unsafe stored filename detected.")

    resolved_base = base_dir.resolve()
    target = (resolved_base / safe_case_id / safe_evidence_id / stored_filename).resolve()

    if not target.is_relative_to(resolved_base):
        raise StorageError("Attempted access outside evidence storage vault.")

    return target


def write_evidence_file(
    base_dir: Path,
    case_id: str,
    evidence_id: str,
    stored_filename: str,
    raw_bytes: bytes,
) -> Path:
    """Write original evidence bytes once using exclusive file creation."""
    target = resolve_evidence_path(base_dir, case_id, evidence_id, stored_filename)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        # 'xb' guarantees we never overwrite existing original evidence
        with target.open("xb") as handle:
            handle.write(raw_bytes)
            handle.flush()
    except FileExistsError as exc:
        raise StorageError("Evidence file already exists at target vault location.") from exc
    except OSError as exc:
        raise StorageError("Failed to persist evidence file to vault storage.") from exc
    return target
