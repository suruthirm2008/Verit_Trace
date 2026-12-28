# API Contracts — Stage 0

Base URL (local dev): `http://127.0.0.1:8000/api`  
Interactive OpenAPI / Swagger UI: `http://127.0.0.1:8000/docs`

## Standard Error Format

All domain and validation errors return structured JSON:

```json
{
  "error_code": "not_found",
  "message": "Investigation case '...' was not found.",
  "details": null
}
```

Validation errors (`422`) include field-level entries inside `details`:

```json
{
  "error_code": "request_validation_error",
  "message": "One or more fields failed validation.",
  "details": [
    { "field": "title", "message": "String should have at least 3 characters" }
  ]
}
```

---

## System

### `GET /api/health`
Returns backend status, SQLite connectivity, and safe non-secret vault settings.

- `200 OK` (healthy) / `503 Service Unavailable` (database unreachable)

```json
{
  "status": "healthy",
  "app_name": "Evidence-Grounded AI Digital Forensics",
  "app_stage": "Stage 0 Foundation",
  "version": "0.1.0",
  "backend": "online",
  "database": "connected",
  "database_engine": "SQLite",
  "storage": {
    "vault_mode": "isolated_local_storage",
    "allowed_formats": ["CSV", "JSON"],
    "max_upload_size_mb": 10,
    "hash_algorithm": "SHA-256",
    "encryption_at_rest": false,
    "integrity_note": "SHA-256 hashing provides integrity verification only. Encryption at rest and digital signatures are planned for later stages."
  },
  "checked_at": "2026-12-25T00:00:00Z"
}
```

---

## Dashboard

### `GET /api/dashboard/summary`
Returns live counts strictly computed from SQLite.

- `200 OK`

```json
{
  "total_cases": 0,
  "active_cases": 0,
  "closed_cases": 0,
  "archived_cases": 0,
  "total_evidence": 0,
  "integrity_breakdown": { "verified": 0, "mismatch": 0, "missing": 0, "unverified": 0 },
  "file_type_breakdown": { "csv": 0, "json": 0 },
  "recent_cases": [],
  "recent_activities": [],
  "system_status": {
    "backend_status": "online",
    "database_status": "connected",
    "checked_at": "2026-12-25T00:00:00Z"
  }
}
```

---

## Investigation Cases

### `POST /api/cases`
Create a new investigation case (`status` starts as `active`). Logs `case.created`.

Request body:
```json
{
  "title": "Unauthorized SSH Access Review",
  "description": "Investigating repeated SSH authentication failures.",
  "investigation_scope": "Linux bastion host logs, 2026-12-01 to 2026-12-03 UTC.",
  "source_information": "SIEM ticket INC-1042"
}
```
Response: `201 Created` returning `CaseResponse` with `id`, `status`, `evidence_count`, `evidence_summary` (`total`, `csv`, `json`, `verified`, `mismatch`, `missing`, `unverified`), `latest_activity`, `created_at`, `updated_at`.

### `GET /api/cases`
Query params:
- `search` (optional, max 200 chars)
- `status` (`active`|`closed`|`archived`|`all`, optional)
- `sort_by` (`updated_at`|`created_at`|`title`|`status`|`evidence_count`, default `updated_at`)
- `sort_order` (`asc`|`desc`, default `desc`)
- `page` (optional, >= 1, max 10000) and `page_size` (optional, 1–100)
- `limit` (1–500, default 100) and `offset` (>= 0, default 0) — retained for backward compatibility

Invalid query values return `422 Unprocessable Content`.

Response: `200 OK`:
```json
{
  "items": [],
  "total": 0,
  "page": 1,
  "page_size": 10,
  "total_pages": 0,
  "sort_by": "updated_at",
  "sort_order": "desc"
}
```

### `GET /api/cases/{case_id}`
Response: `200 OK` returning `CaseResponse`, or `404 Not Found`.

### `PUT /api/cases/{case_id}`
Partial or full update of editable fields (`title`, `description`, `investigation_scope`, `source_information`, `status`: `active`|`closed`). Logs `case.updated` or `case.status_changed`.

Response: `200 OK` returning updated `CaseResponse`, or `404 Not Found`.

### `PATCH /api/cases/{case_id}/archive`
Archives the case while preserving all linked evidence records. Logs `case.archived`.

Response: `200 OK` returning archived `CaseResponse`, `404 Not Found`, or `409 Conflict` if already archived.

---

## Evidence Vault

### `POST /api/cases/{case_id}/evidence`
Content-Type: `multipart/form-data`, form field: `file` (`.csv` or `.json`).

Validates:
- Case exists (`404`) and is not archived (`409`).
- Extension is `.csv` or `.json` (`415`).
- Size within limit (`413`).
- Non-empty UTF-8 text without null bytes and structurally valid CSV (header + `>= 1` data row) or JSON (non-empty object/array) (`400`).
- Duplicate SHA-256 within the same case returns `409 Conflict` (`duplicate_evidence`). Identical bytes are permitted in different cases.

Stores bytes safely with generated filename, computes & verifies SHA-256, logs `evidence.uploaded`.

Response: `201 Created` returning `EvidenceResponse`:
```json
{
  "id": "uuid",
  "case_id": "uuid",
  "case_title": "Unauthorized SSH Access Review",
  "original_filename": "auth_events.csv",
  "file_type": "csv",
  "file_size": 1024,
  "sha256_hash": "64-char-hex-digest",
  "storage_reference": "vault://evidence/<case_id>/<evidence_id>",
  "integrity_status": "verified",
  "uploaded_at": "2026-12-25T00:00:00Z",
  "last_verified_at": "2026-12-25T00:00:00Z"
}
```

### `POST /api/cases/{case_id}/evidence/batch`
Content-Type: `multipart/form-data`, form field: `files` (1–20 `.csv` or `.json` files).
- Supports partial success: each file is validated, hashed, and checked for duplicates within the case independently; one invalid or duplicate file does not roll back valid uploads.
- Returns `200 OK` with `BatchEvidenceUploadResponse` (`case_id`, `total_files`, `uploaded_count`, `duplicate_count`, `failed_count`, `results[]` where each item has `status`: `"uploaded"` | `"duplicate"` | `"rejected"` | `"failed"`).

### `GET /api/cases/{case_id}/evidence`
Lists evidence linked to `case_id` (`404` if case missing).

Response: `200 OK` returning `{ "items": EvidenceResponse[], "total": number }`.

### `GET /api/evidence`
Lists all evidence records with optional filters: `case_id`, `file_type`, `integrity_status`, `search`, `limit`, `offset`.

Response: `200 OK` returning `{ "items": EvidenceResponse[], "total": number }`.

### `GET /api/evidence/{evidence_id}`
Response: `200 OK` returning `EvidenceResponse`, or `404 Not Found`.

### `POST /api/evidence/{evidence_id}/verify`
Reads stored original file from the vault, recalculates SHA-256, compares against stored digest, updates `integrity_status` (`verified` | `mismatch` | `missing`) and `last_verified_at`, and logs `evidence.verified_ok` or `evidence.verified_failed`.

Response: `200 OK` returning `EvidenceVerificationResponse`:
```json
{
  "evidence_id": "uuid",
  "case_id": "uuid",
  "original_filename": "auth_events.csv",
  "recorded_sha256": "64-char-hex-digest",
  "computed_sha256": "64-char-hex-digest",
  "matches": true,
  "integrity_status": "verified",
  "checked_at": "2026-12-25T00:00:00Z",
  "message": "Integrity verified: recalculated SHA-256 matches the recorded hash."
}
```

---

## Activity Logs

### `GET /api/activity`
Query params: `case_id`, `action`, `search`, `limit` (1–500, default 100), `offset` (default 0).

Response: `200 OK` returning `{ "items": ActivityLogResponse[], "total": number }`.

---

## Log Processing & Normalization (Phase 1 — Person 3)

### `POST /api/evidence/{evidence_id}/process`
Triggers explicit parsing, validation, UTC normalization, non-auth separation, and within-evidence duplicate/conflict classification on a verified stored CSV or JSON evidence file.
- `404 Not Found`: Evidence does not exist.
- `409 Conflict`: Case is `archived` (read-only for new uploads and processing runs; no run, normalized event, rejected record, or processing activity log is created), or evidence integrity is `mismatch`, `missing`, `unverified`, or stored bytes do not match recorded SHA-256.
- `200 OK`: Returns `ProcessEvidenceResponse` (`{ "run": LogProcessingRunResponse, "message": string }`). Older completed runs for the same `evidence_id` are preserved in history and marked `is_superseded=true`.

### `GET /api/evidence/{evidence_id}/logs/runs`
Lists log processing runs (including superseded history by default) for a single evidence item.

### `GET /api/cases/{case_id}/logs/runs`
Lists log processing runs for a case (`include_superseded` defaults to `true`).

### `GET /api/cases/{case_id}/logs/events`
Query params: `evidence_id`, `run_id`, `event_category` (`all`|`auth`|`non_auth`), `outcome`, `duplicate_status` (`all`|`unique`|`exact_duplicate`|`equivalent_duplicate`|`conflict`), `search`, `include_superseded` (default `false`), `page` (>= 1), `page_size` (1–200).

### `GET /api/cases/{case_id}/logs/rejected`
Query params: `evidence_id`, `run_id`, `search`, `include_superseded` (default `false`), `page` (>= 1), `page_size` (1–200).

### `GET /api/cases/{case_id}/logs/conflicts`
Query params: `evidence_id`, `run_id`, `duplicate_status` (`all`|`exact_duplicate`|`equivalent_duplicate`|`conflict`), `page` (>= 1), `page_size` (1–200).

---

## Evidence Integrity, History & Manifests (Phase 1 — Person 4)

### `POST /api/cases/{case_id}/integrity/verify`
Recalculates SHA-256 for every stored evidence artifact in `case_id`, updates `evidence.integrity_status` (`verified` | `mismatch` | `missing` | `unverified`) — preserving an existing `mismatch` status on transient `inaccessible` read errors — advances `last_verified_at` only after an actual SHA-256 calculation and comparison (`verified` or `mismatch`), appends an immutable `integrity_check_records` row per item (`check_outcome`: `verified` | `mismatch` | `missing` | `inaccessible`), logs item and summary (`integrity.case_verified`) activity events, and returns `CaseIntegrityVerifyResponse`. Remains allowed on `archived` cases.

### `GET /api/cases/{case_id}/integrity/history`
Query params: `evidence_id`, `check_outcome` (`all`|`verified`|`mismatch`|`missing`|`inaccessible`), `page` (>= 1), `page_size` (1–200).
Returns `IntegrityHistoryListResponse` ordered newest-first.

### `GET /api/evidence/{evidence_id}/integrity/history`
Query params: `page` (>= 1), `page_size` (1–200).
Returns `IntegrityHistoryListResponse` for a single evidence artifact.

### `GET /api/cases/{case_id}/integrity/manifest`
Query params: `format` (`json`|`sha256sums`, default `json`), `download` (`true`|`false`, default `false`).
- Generates a deterministic manifest (`EvidenceManifestResponse` JSON or `SHA256SUMS.txt` `<sha256>  <filename>` lines) without exposing OS filesystem paths and without altering `integrity_status` or auto-marking unverified files as verified.
- Explicitly separates upload-time `recorded_sha256` from `latest_verified_sha256` obtained during actual integrity checks.
- Setting `download=true` adds `Content-Disposition: attachment` and logs `integrity.manifest_exported`.

---

## Incident Timeline Reconstruction (Phase 2 — Module 5, Person 2)

### `GET /api/cases/{case_id}/timeline`
Strictly read-only reconstruction over existing Phase 1 normalized events (`normalized_events`), joined with `log_processing_runs` and `evidence` for live DB integrity context and completeness indicators. Never mutates records or evidence files.

Query params:
- `start_time`, `end_time` (optional ISO-8601 datetime strings with explicit timezone/offset; returns `400` on invalid syntax, missing timezone, or `start_time > end_time`)
- `evidence_id` (optional UUID scoped to `case_id`)
- `account` (optional case-insensitive match)
- `source_ip` (optional exact IP match)
- `event_type` (optional case-insensitive match)
- `outcome` (optional case-insensitive match: `success`, `failed`, `denied`, `blocked`, etc.)
- `event_category` (`auth`|`non_auth`|`all`, default `auth`)
- `duplicate_status` (`all`|`unique`|`exact_duplicate`|`equivalent_duplicate`|`conflict`, default `all` — preserves duplicate and conflict records)
- `search` (optional substring search across event ID, account, host, IP, action, event type, resource, details, filename)
- `sort_order` (`asc`|`desc`, default `asc` with deterministic cross-file tie-breaking on `timestamp_utc`, `event_id`, `original_filename`, `record_index`, `id`)
- `include_superseded` (boolean, default `false`)
- `page` (`>= 1`, default `1`), `page_size` (`1–200`, default `50`)

Response: `200 OK` returning `TimelineResponse` (`case`, `items[]`, `summary`, `facets`, `total`, `page`, `page_size`, `total_pages`, `sort_order`, `event_category`, `include_superseded`), or `404 Not Found` if `case_id` does not exist. Each item distinguishes `evidence_sha256` (processing snapshot), `current_recorded_sha256` (DB upload baseline), and `evidence_integrity_status` / `evidence_last_verified_at` (last explicit integrity check).

---

## Suspicious Activity Detection (Phase 2 — Module 6, Person 1)

### `GET /api/cases/{case_id}/detections`
Strictly read-only deterministic detection over existing Phase 1 normalized authentication events (`event_category='auth'`). Never mutates records or evidence bytes.

Rules evaluated:
- `AUTH-R1`: Repeated Failed Login Attempts (default `>= 3` in `15 min`, high at `>= 5`).
- `AUTH-R2`: Failed Attempts Followed by Successful Login (default `>= 2` fails within `30 min` before success; high only when both non-null `source_ip` and non-empty `host` match).
- `AUTH-R3`: High-Frequency Login Burst (default `>= 5` logins in `10 min`, high at `>= 10`).
- `AUTH-R4`: Account Authentication Across Multiple Source IPs (default `>= 2` distinct non-null IPs in `1440 min`, medium at `>= 3`).
- `AUTH-R5`: Account Authentication Across Multiple Hosts (default `>= 2` distinct non-empty hosts in `1440 min`, medium at `>= 3`).
- `AUTH-R6`: Shared Source IP Across Multiple Accounts (default `>= 2` distinct accounts from one non-null IP in `1440 min`, severity `low`).
- `DQ-R1`: Conflicting Authentication Event Records (data-quality indicator, severity `info`).

Filter & threshold query params: `severity`, `rule_id`, `account`, `source_ip`, `evidence_id`, `search`, `include_superseded` (default `false`), plus bounded numeric overrides for each rule threshold/window (`422` if out of range).

Cross-file identical records collapse for counting only when both `event_id` and `canonical_fingerprint` match while retaining links to every originating evidence file. Conflicting records never inflate `AUTH-R1..AUTH-R6` counts. Response returns `DetectionReportResponse` (`case`, `disclaimer`, `thresholds`, `summary`, `findings[]`, `facets`, `include_superseded`).

---

## Event Correlation (Phase 2 — Module 7, Person 3)

### `GET /api/cases/{case_id}/correlations`
Strictly read-only deterministic cross-category correlation over `normalized_events` (`auth`, `file_access`, `network_activity`, `integrity_check`), anchored read-only to Module 6 `detection_engine` findings. Never mutates database records or stored evidence bytes.

Rules evaluated:
- `CORR-R1`: Same-resource `file_access` sequence (`directly_observed` for identical non-loopback `(account, host, source_ip)` within `resource_window_minutes=60`; else `weak_ambiguous`).
- `CORR-R2`: Post-login session window context (`login success` -> `file_access`/`network_activity` [-> `logout`]) within `session_window_minutes=120`, bounded by next `login success` (`possible_review`).
- `CORR-R3`: Failed login near operational event with no intervening `login success` within `failed_auth_window_minutes=30` (`weak_ambiguous`).
- `CORR-R4`: `file_access` -> `network_activity` proximity within `network_window_minutes=30` (`possible_review`; never asserts data exfiltration).
- `CORR-R5`: Read-only membership anchor linking Module 6 `finding_id` to correlated event IDs (`directly_observed` membership reference).
- `CORR-R6`: Valid non-loopback IP in `network_activity.resource` matching another event's non-loopback `source_ip` within `ip_reference_window_minutes=1440` (`weak_ambiguous`; hostnames/URLs/ports/loopback excluded).
- `CORR-R7`: Isolates `integrity_check` / collection markers into `contextual_markers[]` (excluded from operational chains).
- `CORR-DQ`: Surfaces within-file and cross-file conflicting `event_id` records (`contradictory_or_missing`), never merged or allowed to bridge candidate groups.

Candidate groups merge **only** `directly_observed` and `possible_review` links (`CORR-R1`, `CORR-R2`, `CORR-R4`) sharing exact `(account, host, non-loopback source_ip)` and obeying `max_group_span_minutes` (default `240`). Cross-file identical copies collapse only when both `event_id` and `canonical_fingerprint` match while retaining all originating evidence references.

Query params: `confidence_tier`, `rule_id`, `account`, `source_ip`, `host`, `resource`, `evidence_id`, `search`, `include_superseded` (default `false`), `include_contextual_markers` (default `false`), plus bounded numeric window overrides (`422` if out of range). Response returns `CorrelationReportResponse`.

---

## Evidence Explorer (Phase 2 — Module 8, Person 4)

Read-only inspection and bounded preview endpoints. No raw file download endpoint is exposed. Zero database mutations occur during browsing or previews.

### `GET /api/explorer/evidence`
Query params: `case_id`, `file_type` (`all`|`csv`|`json`), `integrity_status` (`all`|`verified`|`mismatch`|`missing`|`unverified`), `processed_state` (`all`|`processed`|`unprocessed`), `search`, `sort_by` (`uploaded_at`|`original_filename`|`file_size`|`integrity_status`), `sort_order` (`asc`|`desc`), `page` (`>= 1`), `page_size` (`1–100`).
Returns paginated `ExplorerEvidenceListResponse` enriched with run/event/rejected/conflict/check counts.

### `GET /api/explorer/evidence/{evidence_id}`
Optional `case_id` query guard (`404` if artifact does not exist in `case_id`). Returns `ExplorerEvidenceDetailResponse` linking case context, metadata, integrity history, processing runs, timeline summary, Module 6 detection finding references, Module 7 correlation group/link references, artifact-scoped activity logs, and uncertainty notes.

### `GET /api/explorer/evidence/{evidence_id}/preview`
Optional `case_id` query guard (`404` if mismatched). Query params: `mode` (`auto`|`structured`|`raw`), `page` (`>= 1`), `page_size` (`1–50`, clamped to max `50` rows/page for CSV and max `25` items/page for JSON; raw excerpt capped at `128 KB`).
- Opens stored file in binary read-only mode (`'rb'`), computes SHA-256 incrementally in 64 KiB chunks against `recorded_sha256`, enforces a 128 KB raw excerpt cap, streams CSV rows, caps structured JSON parsing at `min(max_upload_size_bytes, 5 MiB)` (falling back to the bounded 128 KB raw excerpt above that limit), and sets `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- Never modifies original evidence bytes, never updates `Evidence.integrity_status` or `last_verified_at`, and gracefully handles `mismatch`, `missing`, `inaccessible`, malformed, empty, and truncated files without exposing OS filesystem paths.
