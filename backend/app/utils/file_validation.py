"""Structural validation utilities for untrusted uploaded evidence files.

Note: Validation here is strictly structural (encoding, syntax, non-empty container/rows).
Record-level log validation and schema normalization belong to Person 3.
"""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import PurePosixPath, PureWindowsPath

from app.core.exceptions import UnsupportedFileTypeError, ValidationError

# Strip ASCII control characters and unsafe filename punctuation for display metadata
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_MAX_DISPLAY_FILENAME_LEN = 200
ALLOWED_EVIDENCE_TYPES: dict[str, str] = {
    ".csv": "csv",
    ".json": "json",
}


def sanitize_display_filename(raw_filename: str | None) -> str:
    """Extract a safe display basename from an untrusted user-supplied filename.

    This value is stored strictly as display metadata and is NEVER used as a
    filesystem path.
    """
    if not raw_filename:
        raise ValidationError("Uploaded file must include a filename.")

    # Handle both Windows and POSIX path separators regardless of host OS
    name = PureWindowsPath(raw_filename).name
    name = PurePosixPath(name).name
    name = _CONTROL_CHARS_RE.sub("", name).strip()

    if not name or name in {".", ".."}:
        raise ValidationError("Uploaded filename is invalid.")

    if len(name) > _MAX_DISPLAY_FILENAME_LEN:
        suffix = PurePosixPath(name).suffix[:16]
        stem = name[: _MAX_DISPLAY_FILENAME_LEN - len(suffix)]
        name = f"{stem}{suffix}"

    return name


def validate_extension(filename: str) -> tuple[str, str]:
    """Validate that the file extension is supported (.csv or .json).

    Returns (lowercase_extension, normalized_file_type).
    """
    ext = PurePosixPath(filename).suffix.lower()
    if ext not in ALLOWED_EVIDENCE_TYPES:
        raise UnsupportedFileTypeError(
            f"Unsupported file format '{ext or 'none'}'. Only CSV (.csv) and JSON (.json) files are accepted."
        )
    return ext, ALLOWED_EVIDENCE_TYPES[ext]


def validate_evidence_content(raw_bytes: bytes, file_type: str) -> None:
    """Validate untrusted uploaded bytes match structural CSV or JSON requirements.

    Keeps record-level field validation decoupled (handled later by log processing).
    """
    if not raw_bytes:
        raise ValidationError("Uploaded evidence file is empty (0 bytes).")

    if b"\x00" in raw_bytes:
        raise ValidationError(
            "Uploaded file contains binary null bytes and is not a valid text-based CSV or JSON file."
        )

    try:
        decoded = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError("Uploaded file must be valid UTF-8 encoded text.") from exc

    if not decoded.strip():
        raise ValidationError("Uploaded evidence file contains no readable content.")

    if file_type == "json":
        try:
            parsed = json.loads(decoded)
        except json.JSONDecodeError as exc:
            raise ValidationError(
                f"Invalid JSON syntax at line {exc.lineno}, column {exc.colno}."
            ) from exc

        if not isinstance(parsed, (dict, list)):
            raise ValidationError(
                "JSON evidence root must be a JSON object or array, not a scalar value."
            )
        if len(parsed) == 0:
            raise ValidationError("JSON evidence structure cannot be empty.")
        if isinstance(parsed, dict) and "records" in parsed:
            records = parsed["records"]
            if not isinstance(records, list):
                raise ValidationError("JSON 'records' field must be an array.")
            if len(records) == 0:
                raise ValidationError("JSON 'records' array cannot be empty.")

    elif file_type == "csv":
        try:
            reader = csv.reader(io.StringIO(decoded, newline=""))
            non_empty_rows = [
                row for row in reader if any(cell.strip() for cell in row)
            ]
        except csv.Error as exc:
            raise ValidationError(f"Invalid CSV structure: {exc}") from exc

        if not non_empty_rows:
            raise ValidationError("CSV file must contain at least one non-empty row.")
        header = non_empty_rows[0]
        if not any(cell.strip() for cell in header):
            raise ValidationError("CSV header row cannot be empty.")
        if len(non_empty_rows) < 2:
            raise ValidationError(
                "CSV file must include a header row and at least one non-empty data row."
            )
    else:
        raise UnsupportedFileTypeError(f"Unsupported evidence type '{file_type}'.")
