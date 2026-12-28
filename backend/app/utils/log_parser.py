"""Deterministic log parsing, validation, normalization, and duplicate classification.

This module is pure (performs no database writes and never modifies evidence files)
so it can be tested independently and reused cleanly across modules.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.models.log_processing import DuplicateClassification, EventCategory

AUTH_EVENT_TYPES = frozenset({"login", "logout", "auth", "authentication", "session_auth"})
AUTH_ACTIONS = frozenset(
    {"interactive_login", "remote_login", "session_logout", "login", "logout"}
)

AUTH_OUTCOME_MAP: dict[str, str] = {
    "success": "success",
    "succeeded": "success",
    "ok": "success",
    "failed": "failed",
    "failure": "failed",
    "fail": "failed",
}

NON_AUTH_OUTCOME_MAP: dict[str, str] = {
    "success": "success",
    "succeeded": "success",
    "failed": "failed",
    "failure": "failed",
    "denied": "denied",
    "blocked": "blocked",
}

LEGACY_FIELD_ALIASES: dict[str, str] = {
    "timestamp_utc": "timestamp",
    "username": "account",
    "status": "outcome",
}

KNOWN_STRING_FIELDS = frozenset(
    {
        "timestamp",
        "timestamp_utc",
        "host",
        "account",
        "username",
        "source_ip",
        "action",
        "outcome",
        "status",
        "event_type",
        "event_id",
        "resource",
        "details",
        "case_id",
        "record_origin",
        "source_reference",
    }
)

CORE_RECOGNIZED_COLUMNS = frozenset(
    {
        "timestamp",
        "timestamp_utc",
        "host",
        "account",
        "username",
        "action",
        "outcome",
        "status",
        "event_type",
        "event_id",
    }
)


class LogParseError(Exception):
    """Raised when an entire evidence file cannot be parsed into log records."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


@dataclass
class WarningItem:
    code: str
    message: str


@dataclass
class ParsedNormalizedEvent:
    id: str
    record_index: int
    source_row_or_index: str
    external_case_id: str | None
    event_id: str
    timestamp_utc: datetime
    raw_timestamp: str
    host: str
    account: str
    source_ip: str | None
    action: str
    outcome: str
    event_type: str
    event_category: str
    resource: str
    details: str
    record_origin: str
    source_reference: str
    duplicate_status: str
    duplicate_of_event_id: str | None
    canonical_fingerprint: str
    raw_fingerprint: str
    conflict_details: str | None
    warnings: list[WarningItem] = field(default_factory=list)


@dataclass
class ParsedRejectedRecord:
    record_index: int
    source_row_or_index: str
    raw_event_id: str | None
    error_codes: list[str]
    error_messages: list[str]
    raw_record: Any


@dataclass
class FileProcessingResult:
    detected_schema: str
    external_case_id: str | None
    external_case_title: str | None
    total_records: int
    accepted_events: list[ParsedNormalizedEvent]
    rejected_records: list[ParsedRejectedRecord]
    warnings: list[WarningItem]


@dataclass
class _RawEntry:
    record_index: int
    source_row_or_index: str
    raw_obj: Any
    pre_errors: list[tuple[str, str]] = field(default_factory=list)


def _sha256_json(parts: list[Any]) -> str:
    serialized = json.dumps(parts, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _parse_strict_iso_utc(raw_value: str) -> tuple[datetime | None, tuple[str, str] | None]:
    """Parse an ISO-8601 timestamp string that MUST include time and explicit timezone."""
    stripped = raw_value.strip()
    if "T" not in stripped and "t" not in stripped and " " not in stripped:
        return None, (
            "invalid_timestamp",
            f"Timestamp '{raw_value}' must be a full ISO-8601 datetime with time and timezone.",
        )

    try:
        dt = datetime.fromisoformat(stripped)
    except ValueError:
        return None, (
            "invalid_timestamp",
            f"Invalid ISO-8601 timestamp '{raw_value}'.",
        )

    if dt.tzinfo is None or dt.utcoffset() is None:
        return None, (
            "missing_timezone",
            f"Timestamp '{raw_value}' is missing a required timezone offset or 'Z'.",
        )

    return dt.astimezone(timezone.utc), None


def _extract_csv_entries(decoded: str) -> tuple[list[_RawEntry], str]:
    """Parse CSV text into raw entries while detecting short/long row column mismatches."""
    reader = csv.reader(io.StringIO(decoded, newline=""))
    rows = list(reader)
    if not rows:
        raise LogParseError("empty_file", "CSV evidence file contains no header or records.")

    raw_header = [col.strip() for col in rows[0]]
    if not raw_header or all(col == "" for col in raw_header):
        raise LogParseError("invalid_csv_header", "CSV header row is empty.")

    if len(set(raw_header)) != len(raw_header):
        raise LogParseError("duplicate_csv_headers", "CSV header contains duplicate column names.")

    recognized = sum(1 for col in raw_header if col in CORE_RECOGNIZED_COLUMNS)
    if recognized < 3:
        raise LogParseError(
            "unrecognized_schema",
            "CSV header does not match expected authentication or forensic log columns.",
        )

    has_legacy_cols = any(col in LEGACY_FIELD_ALIASES for col in raw_header)
    has_v1_cols = "timestamp" in raw_header and "account" in raw_header and "outcome" in raw_header
    if has_v1_cols and not has_legacy_cols:
        detected_schema = "phase1_v1"
    elif has_legacy_cols and not has_v1_cols:
        detected_schema = "legacy_v0"
    else:
        detected_schema = "mixed"

    data_rows = rows[1:]
    if not data_rows:
        raise LogParseError("no_records", "CSV file contains a header row but 0 data records.")

    entries: list[_RawEntry] = []
    expected_len = len(raw_header)

    for idx, row in enumerate(data_rows):
        csv_line = idx + 2  # Header is line 1
        source_loc = f"csv_line={csv_line}"
        if not row:
            # Skip completely blank trailing lines
            continue

        pre_errors: list[tuple[str, str]] = []
        raw_dict: dict[str, Any] = {}

        if len(row) < expected_len:
            pre_errors.append(
                (
                    "too_few_columns",
                    f"Row has {len(row)} column(s), expected {expected_len}.",
                )
            )
            for col_idx, val in enumerate(row):
                raw_dict[raw_header[col_idx]] = val
        elif len(row) > expected_len:
            pre_errors.append(
                (
                    "too_many_columns",
                    f"Row has {len(row)} column(s), expected {expected_len}.",
                )
            )
            for col_idx in range(expected_len):
                raw_dict[raw_header[col_idx]] = row[col_idx]
            raw_dict["_extra_columns"] = row[expected_len:]
        else:
            for col_idx, col_name in enumerate(raw_header):
                raw_dict[col_name] = row[col_idx]

        entries.append(
            _RawEntry(
                record_index=idx,
                source_row_or_index=source_loc,
                raw_obj=raw_dict,
                pre_errors=pre_errors,
            )
        )

    if not entries:
        raise LogParseError("no_records", "CSV file contains 0 non-empty data rows.")

    return entries, detected_schema


def _extract_json_entries(
    decoded: str,
) -> tuple[list[_RawEntry], str, str | None, str | None, list[WarningItem]]:
    """Parse JSON object wrapper (`records[]`) or top-level array into raw entries."""
    try:
        parsed = json.loads(decoded)
    except json.JSONDecodeError as exc:
        raise LogParseError(
            "invalid_json",
            f"Invalid or truncated JSON at line {exc.lineno}, column {exc.colno}.",
        ) from exc

    run_warnings: list[WarningItem] = []
    external_case_id: str | None = None
    external_case_title: str | None = None
    schema_version: str | None = None

    if isinstance(parsed, dict):
        raw_cid = parsed.get("case_id")
        if isinstance(raw_cid, str) and raw_cid.strip():
            external_case_id = raw_cid.strip()
        raw_title = parsed.get("case_title")
        if isinstance(raw_title, str) and raw_title.strip():
            external_case_title = raw_title.strip()
        raw_sv = parsed.get("schema_version")
        if isinstance(raw_sv, str) and raw_sv.strip():
            schema_version = raw_sv.strip()

        records = parsed.get("records")
        if not isinstance(records, list):
            raise LogParseError(
                "invalid_json_structure",
                "JSON object must contain a 'records' array.",
            )
    elif isinstance(parsed, list):
        records = parsed
        run_warnings.append(
            WarningItem(
                code="unwrapped_json_array",
                message="JSON file uses a top-level array rather than a metadata wrapper object.",
            )
        )
    else:
        raise LogParseError(
            "invalid_json_structure",
            "JSON root must be an object with a 'records' array or a list of log records.",
        )

    if not records:
        raise LogParseError("no_records", "JSON file contains 0 log records.")

    saw_legacy = False
    saw_v1 = False
    entries: list[_RawEntry] = []

    for idx, item in enumerate(records):
        if isinstance(item, dict):
            if any(k in item for k in LEGACY_FIELD_ALIASES):
                saw_legacy = True
            if "timestamp" in item or "account" in item or "outcome" in item:
                saw_v1 = True
        entries.append(
            _RawEntry(
                record_index=idx,
                source_row_or_index=f"json_index={idx}",
                raw_obj=item,
            )
        )

    if schema_version == "1.0" or (saw_v1 and not saw_legacy):
        detected_schema = "phase1_v1"
    elif saw_legacy and not saw_v1:
        detected_schema = "legacy_v0"
    elif saw_legacy and saw_v1:
        detected_schema = "mixed"
    else:
        detected_schema = "unknown"

    return entries, detected_schema, external_case_id, external_case_title, run_warnings


def _validate_and_normalize_entry(
    entry: _RawEntry,
    *,
    file_external_case_id: str | None,
) -> tuple[ParsedNormalizedEvent | None, ParsedRejectedRecord | None]:
    """Validate a single CSV or JSON record and normalize fields without discarding bad input."""
    errors: list[tuple[str, str]] = list(entry.pre_errors)
    warnings: list[WarningItem] = []

    raw_obj = entry.raw_obj
    if not isinstance(raw_obj, dict):
        errors.append(
            (
                "non_object_record",
                f"Record at {entry.source_row_or_index} must be an object, got {type(raw_obj).__name__}.",
            )
        )
        return None, ParsedRejectedRecord(
            record_index=entry.record_index,
            source_row_or_index=entry.source_row_or_index,
            raw_event_id=None,
            error_codes=[c for c, _ in errors],
            error_messages=[m for _, m in errors],
            raw_record={"_raw_value": raw_obj},
        )

    raw_event_id_val = raw_obj.get("event_id")
    raw_event_id = (
        raw_event_id_val.strip()
        if isinstance(raw_event_id_val, str) and raw_event_id_val.strip()
        else None
    )

    # Check types strictly on known string fields (reject numbers/booleans/lists/dicts in JSON)
    type_error_fields: set[str] = set()
    for field_name in KNOWN_STRING_FIELDS:
        if field_name in raw_obj:
            val = raw_obj[field_name]
            if val is not None and not isinstance(val, str):
                type_error_fields.add(field_name)
                errors.append(
                    (
                        "invalid_field_type",
                        f"Field '{field_name}' must be a string, got {type(val).__name__}.",
                    )
                )

    # Map canonical and legacy alias fields
    mapped_aliases: list[str] = []

    def get_str_field(canonical: str, legacy: str | None = None) -> tuple[str | None, bool]:
        """Return (raw_value_or_None, had_type_error)."""
        if canonical in raw_obj:
            if canonical in type_error_fields:
                return None, True
            val = raw_obj[canonical]
            if isinstance(val, str):
                return val, False
            return None, False
        if legacy and legacy in raw_obj:
            if legacy in type_error_fields:
                return None, True
            val = raw_obj[legacy]
            mapped_aliases.append(f"{legacy}->{canonical}")
            if isinstance(val, str):
                return val, False
            return None, False
        return None, False

    raw_ts, ts_type_err = get_str_field("timestamp", "timestamp_utc")
    raw_host, host_type_err = get_str_field("host")
    raw_account, acc_type_err = get_str_field("account", "username")
    raw_ip, ip_type_err = get_str_field("source_ip")
    raw_action, action_type_err = get_str_field("action")
    raw_outcome, outcome_type_err = get_str_field("outcome", "status")
    raw_event_type, etype_type_err = get_str_field("event_type")
    raw_event_id_str, eid_type_err = get_str_field("event_id")
    raw_resource, _ = get_str_field("resource")
    raw_details, _ = get_str_field("details")
    raw_case_id, _ = get_str_field("case_id")
    raw_origin, _ = get_str_field("record_origin")
    raw_source_ref, _ = get_str_field("source_reference")

    if mapped_aliases:
        warnings.append(
            WarningItem(
                code="legacy_field_mapped",
                message=f"Mapped legacy field(s): {', '.join(mapped_aliases)}.",
            )
        )

    # Required non-empty field checks
    required_checks = [
        ("timestamp", raw_ts, ts_type_err),
        ("host", raw_host, host_type_err),
        ("account", raw_account, acc_type_err),
        ("action", raw_action, action_type_err),
        ("outcome", raw_outcome, outcome_type_err),
        ("event_type", raw_event_type, etype_type_err),
        ("event_id", raw_event_id_str, eid_type_err),
    ]
    for fname, fval, had_type_err in required_checks:
        if had_type_err:
            continue
        if fval is None or not fval.strip():
            errors.append(
                (
                    "missing_required_field",
                    f"Required field '{fname}' is missing or empty.",
                )
            )

    # Timestamp validation (must include timezone)
    timestamp_utc: datetime | None = None
    if raw_ts is not None and raw_ts.strip():
        timestamp_utc, ts_err = _parse_strict_iso_utc(raw_ts)
        if ts_err is not None:
            errors.append(ts_err)

    # IP address validation (when present and non-empty)
    normalized_ip: str | None = None
    if not ip_type_err:
        if raw_ip is not None and raw_ip.strip():
            try:
                normalized_ip = str(ipaddress.ip_address(raw_ip.strip()))
            except ValueError:
                errors.append(
                    (
                        "invalid_ip_address",
                        f"Field 'source_ip' value '{raw_ip}' is not a valid IPv4 or IPv6 address.",
                    )
                )
        else:
            warnings.append(
                WarningItem(
                    code="missing_source_ip",
                    message="Record has no 'source_ip' value.",
                )
            )

    # Category (auth vs non_auth) & outcome standardization
    event_type_norm = (raw_event_type or "").strip().lower()
    action_norm = (raw_action or "").strip().lower()
    is_auth = event_type_norm in AUTH_EVENT_TYPES or action_norm in AUTH_ACTIONS
    event_category = EventCategory.AUTH.value if is_auth else EventCategory.NON_AUTH.value

    standardized_outcome: str | None = None
    if raw_outcome is not None and raw_outcome.strip():
        raw_outcome_clean = raw_outcome.strip().lower()
        if is_auth:
            standardized_outcome = AUTH_OUTCOME_MAP.get(raw_outcome_clean)
            if standardized_outcome is None:
                errors.append(
                    (
                        "unsupported_outcome",
                        f"Unsupported authentication outcome '{raw_outcome}'. Expected 'success' or 'failed'.",
                    )
                )
            elif raw_outcome.strip() != standardized_outcome:
                warnings.append(
                    WarningItem(
                        code="outcome_standardized",
                        message=f"Standardized outcome '{raw_outcome}' to '{standardized_outcome}'.",
                    )
                )
        else:
            standardized_outcome = NON_AUTH_OUTCOME_MAP.get(raw_outcome_clean)
            if standardized_outcome is None:
                errors.append(
                    (
                        "unsupported_outcome",
                        f"Unsupported non-authentication outcome '{raw_outcome}'.",
                    )
                )
            warnings.append(
                WarningItem(
                    code="non_authentication_record",
                    message=f"Classified as non-authentication event (event_type='{event_type_norm}').",
                )
            )

    # If any validation error accumulated, capture complete rejection without discarding
    if errors or timestamp_utc is None or standardized_outcome is None:
        return None, ParsedRejectedRecord(
            record_index=entry.record_index,
            source_row_or_index=entry.source_row_or_index,
            raw_event_id=raw_event_id,
            error_codes=[c for c, _ in errors],
            error_messages=[m for _, m in errors],
            raw_record=raw_obj,
        )

    # Provenance fields
    external_case_id = (
        raw_case_id.strip()
        if raw_case_id and raw_case_id.strip()
        else file_external_case_id
    )
    if raw_origin and raw_origin.strip():
        record_origin = raw_origin.strip()
    else:
        record_origin = "legacy_unspecified"
        warnings.append(
            WarningItem(
                code="missing_provenance_metadata_defaulted",
                message="Record omitted 'record_origin'; defaulted to 'legacy_unspecified'.",
            )
        )

    if raw_source_ref and raw_source_ref.strip():
        source_reference = raw_source_ref.strip()
    else:
        source_reference = entry.source_row_or_index
        if not any(w.code == "missing_provenance_metadata_defaulted" for w in warnings):
            warnings.append(
                WarningItem(
                    code="missing_provenance_metadata_defaulted",
                    message="Record omitted 'source_reference'; defaulted to parser row/index.",
                )
            )

    host_norm = (raw_host or "").strip()
    account_norm = (raw_account or "").strip()
    event_id_norm = (raw_event_id_str or "").strip()
    resource_norm = (raw_resource or "").strip()
    details_norm = (raw_details or "").strip()
    raw_ts_trimmed = (raw_ts or "").strip()

    canonical_fp = _sha256_json(
        [
            timestamp_utc.isoformat(),
            host_norm,
            account_norm,
            normalized_ip or "",
            action_norm,
            standardized_outcome,
            event_type_norm,
            event_id_norm,
            resource_norm,
            details_norm,
        ]
    )
    raw_fp = _sha256_json(
        [
            raw_ts_trimmed,
            (raw_host or "").strip(),
            (raw_account or "").strip(),
            (raw_ip or "").strip(),
            (raw_action or "").strip(),
            (raw_outcome or "").strip(),
            (raw_event_type or "").strip(),
            (raw_event_id_str or "").strip(),
            (raw_resource or "").strip(),
            (raw_details or "").strip(),
        ]
    )

    return (
        ParsedNormalizedEvent(
            id=str(uuid.uuid4()),
            record_index=entry.record_index,
            source_row_or_index=entry.source_row_or_index,
            external_case_id=external_case_id,
            event_id=event_id_norm,
            timestamp_utc=timestamp_utc,
            raw_timestamp=raw_ts_trimmed,
            host=host_norm,
            account=account_norm,
            source_ip=normalized_ip,
            action=action_norm,
            outcome=standardized_outcome,
            event_type=event_type_norm,
            event_category=event_category,
            resource=resource_norm,
            details=details_norm,
            record_origin=record_origin,
            source_reference=source_reference,
            duplicate_status=DuplicateClassification.UNIQUE.value,
            duplicate_of_event_id=None,
            canonical_fingerprint=canonical_fp,
            raw_fingerprint=raw_fp,
            conflict_details=None,
            warnings=warnings,
        ),
        None,
    )


def _describe_conflict(candidate: ParsedNormalizedEvent, baseline: ParsedNormalizedEvent) -> str:
    """Summarize exact field differences between a conflicting record and its baseline."""
    diffs: list[str] = []
    comparisons = [
        ("timestamp_utc", candidate.timestamp_utc.isoformat(), baseline.timestamp_utc.isoformat()),
        ("host", candidate.host, baseline.host),
        ("account", candidate.account, baseline.account),
        ("source_ip", candidate.source_ip or "", baseline.source_ip or ""),
        ("action", candidate.action, baseline.action),
        ("outcome", candidate.outcome, baseline.outcome),
        ("event_type", candidate.event_type, baseline.event_type),
        ("resource", candidate.resource, baseline.resource),
        ("details", candidate.details, baseline.details),
    ]
    for field_name, cand_val, base_val in comparisons:
        if cand_val != base_val:
            diffs.append(f"{field_name} ('{cand_val}' vs baseline '{base_val}')")
    if not diffs:
        return f"Conflicting record detected for event_id '{candidate.event_id}'."
    return f"Conflict on event_id '{candidate.event_id}': " + "; ".join(diffs)


def _classify_within_evidence_duplicates(events: list[ParsedNormalizedEvent]) -> None:
    """Classify records sequentially within a single evidence file.

    Rules:
    - First occurrence of `event_id` -> `unique` (baseline).
    - Subsequent record with same `event_id` and matching canonical + raw fingerprint -> `exact_duplicate`.
    - Subsequent record with same `event_id` and matching canonical fingerprint (e.g., equivalent timezone offset) -> `equivalent_duplicate`.
    - Subsequent record with same `event_id` and differing canonical fingerprint -> `conflict` (never auto-merged).
    """
    baselines: dict[str, ParsedNormalizedEvent] = {}
    seen_by_event_id: dict[str, list[ParsedNormalizedEvent]] = {}

    for event in events:
        if event.event_id not in baselines:
            event.duplicate_status = DuplicateClassification.UNIQUE.value
            event.duplicate_of_event_id = None
            baselines[event.event_id] = event
            seen_by_event_id[event.event_id] = [event]
            continue

        baseline = baselines[event.event_id]
        prior_list = seen_by_event_id[event.event_id]
        canonical_matches = [p for p in prior_list if p.canonical_fingerprint == event.canonical_fingerprint]

        if canonical_matches:
            exact_match = any(p.raw_fingerprint == event.raw_fingerprint for p in canonical_matches)
            event.duplicate_of_event_id = baseline.id
            if exact_match:
                event.duplicate_status = DuplicateClassification.EXACT_DUPLICATE.value
            else:
                event.duplicate_status = DuplicateClassification.EQUIVALENT_DUPLICATE.value
            prior_list.append(event)
        else:
            event.duplicate_status = DuplicateClassification.CONFLICT.value
            event.duplicate_of_event_id = baseline.id
            event.conflict_details = _describe_conflict(event, baseline)
            prior_list.append(event)


def parse_and_normalize_evidence(
    raw_bytes: bytes,
    *,
    file_type: str,
    authoritative_case_id: str,
) -> FileProcessingResult:
    """Parse raw CSV/JSON evidence bytes into normalized events, non-auth events, and rejections."""
    if not raw_bytes:
        raise LogParseError("empty_file", "Evidence file is empty (0 bytes).")

    if b"\x00" in raw_bytes:
        raise LogParseError("binary_content", "Evidence file contains null bytes and cannot be parsed as text.")

    try:
        decoded = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise LogParseError("encoding_error", "Evidence file is not valid UTF-8 text.") from exc

    if not decoded.strip():
        raise LogParseError("empty_file", "Evidence file contains no readable content.")

    run_warnings: list[WarningItem] = []
    file_ext_case_id: str | None = None
    file_ext_case_title: str | None = None

    if file_type == "csv":
        entries, detected_schema = _extract_csv_entries(decoded)
    elif file_type == "json":
        (
            entries,
            detected_schema,
            file_ext_case_id,
            file_ext_case_title,
            json_warnings,
        ) = _extract_json_entries(decoded)
        run_warnings.extend(json_warnings)
    else:
        raise LogParseError("unsupported_file_type", f"Unsupported evidence file type '{file_type}'.")

    accepted: list[ParsedNormalizedEvent] = []
    rejected: list[ParsedRejectedRecord] = []

    for entry in entries:
        ok_event, bad_record = _validate_and_normalize_entry(
            entry,
            file_external_case_id=file_ext_case_id,
        )
        if ok_event is not None:
            accepted.append(ok_event)
        elif bad_record is not None:
            rejected.append(bad_record)

    _classify_within_evidence_duplicates(accepted)

    # Collect unique external case IDs seen across wrapper or records for safe cross-checking
    observed_ext_case_ids: list[str] = []
    if file_ext_case_id:
        observed_ext_case_ids.append(file_ext_case_id)
    for ev in accepted:
        if ev.external_case_id and ev.external_case_id not in observed_ext_case_ids:
            observed_ext_case_ids.append(ev.external_case_id)

    effective_ext_case_id = observed_ext_case_ids[0] if observed_ext_case_ids else None
    for ext_id in observed_ext_case_ids:
        if ext_id == authoritative_case_id:
            continue
        if authoritative_case_id.lower().startswith(ext_id.lower() + "-"):
            run_warnings.append(
                WarningItem(
                    code="external_case_prefix_match",
                    message=(
                        f"Evidence declares short external case reference '{ext_id}', which matches "
                        f"the prefix of database case UUID '{authoritative_case_id}'."
                    ),
                )
            )
        else:
            run_warnings.append(
                WarningItem(
                    code="external_case_id_mismatch",
                    message=(
                        f"Evidence declares external case_id '{ext_id}' while associated with "
                        f"database case '{authoritative_case_id}'. Authoritative DB case UUID preserved."
                    ),
                )
            )

    if any(any(w.code == "legacy_field_mapped" for w in ev.warnings) for ev in accepted):
        run_warnings.append(
            WarningItem(
                code="legacy_field_mapped",
                message="Legacy field names (timestamp_utc, username, status) were mapped to the canonical schema.",
            )
        )

    if any(ev.event_category == EventCategory.NON_AUTH.value for ev in accepted):
        non_auth_total = sum(1 for ev in accepted if ev.event_category == EventCategory.NON_AUTH.value)
        run_warnings.append(
            WarningItem(
                code="non_auth_records_separated",
                message=f"Identified and separated {non_auth_total} non-authentication record(s) from auth events.",
            )
        )

    return FileProcessingResult(
        detected_schema=detected_schema,
        external_case_id=effective_ext_case_id,
        external_case_title=file_ext_case_title,
        total_records=len(entries),
        accepted_events=accepted,
        rejected_records=rejected,
        warnings=run_warnings,
    )
