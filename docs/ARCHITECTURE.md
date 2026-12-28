# System Architecture — Stage 0 Foundation

## 1. High-Level Overview

```mermaid
flowchart LR
    UI["React + TypeScript Frontend<br/>(Vite :5173)"] -->|REST /api/*| Proxy["Vite Dev Proxy<br/>(or CORS in prod)"]
    Proxy --> API["FastAPI Backend<br/>(Uvicorn :8000)"]
    API --> Services["Service Layer<br/>(case / evidence / activity / dashboard)"]
    Services --> DB[("SQLite Database<br/>storage/database/forensics.db")]
    Services --> Vault[("Evidence Vault<br/>storage/evidence/{case_id}/{evidence_id}/")]
```

The frontend communicates exclusively with the FastAPI REST API via `frontend/src/services/api.ts`. It never accesses the filesystem or database directly.

## 2. Backend Layering

| Folder | Responsibility |
| --- | --- |
| `app/api/routes/` | Thin HTTP controllers: parse query/body/file inputs, invoke services, return Pydantic schemas. |
| `app/services/` | Business logic, atomic transactions, activity logging, integrity verification workflow. |
| `app/models/` | SQLAlchemy 2.x ORM definitions (`InvestigationCase`, `Evidence`, `ActivityLog`). |
| `app/schemas/` | Pydantic v2 validation and serialization contracts (no raw OS paths exposed). |
| `app/database/` | Engine creation, SQLite PRAGMA enforcement (`foreign_keys=ON`, `WAL`), schema creation, health checks. |
| `app/utils/` | Pure reusable helpers: UTC time, SHA-256 hashing, file content validation, confined vault storage. |
| `app/core/` | Environment settings (`pydantic-settings`), custom exceptions, structured logging. |

## 3. Database Schema (SQLite)

All primary keys are canonical UUID4 strings (`String(36)`), and all timestamps are stored in UTC.

### `investigation_cases`
| Column | Type | Notes |
| --- | --- | --- |
| `id` | `VARCHAR(36)` PK | UUID4 |
| `title` | `VARCHAR(200)` NOT NULL | Indexed |
| `description` | `TEXT` NOT NULL | Case summary |
| `investigation_scope` | `TEXT` NOT NULL | Hosts, sources, timeframes |
| `source_information` | `TEXT` NOT NULL | Intake ticket / origin |
| `status` | `VARCHAR(20)` NOT NULL | Indexed: `active`, `closed`, `archived` |
| `created_at` | `DATETIME` NOT NULL | Indexed UTC timestamp |
| `updated_at` | `DATETIME` NOT NULL | UTC timestamp |

### `evidence`
| Column | Type | Notes |
| --- | --- | --- |
| `id` | `VARCHAR(36)` PK | UUID4 |
| `case_id` | `VARCHAR(36)` FK | References `investigation_cases.id` (`ON DELETE RESTRICT`), indexed |
| `original_filename` | `VARCHAR(255)` NOT NULL | Sanitized display basename only |
| `stored_filename` | `VARCHAR(120)` NOT NULL | Generated `{uuid}.{csv\|json}` (never user-controlled) |
| `file_type` | `VARCHAR(10)` NOT NULL | Indexed: `csv`, `json` |
| `file_size` | `INTEGER` NOT NULL | Raw byte count |
| `sha256_hash` | `VARCHAR(64)` NOT NULL | Indexed lowercase hex digest |
| `storage_reference` | `VARCHAR(255)` UNIQUE | Opaque logical ref `vault://evidence/{case_id}/{evidence_id}` |
| `integrity_status` | `VARCHAR(32)` NOT NULL | Indexed: `verified`, `mismatch`, `missing`, `unverified` |
| `uploaded_at` | `DATETIME` NOT NULL | Indexed UTC timestamp |
| `last_verified_at` | `DATETIME` NULL | Timestamp of latest hash check |

### `activity_logs`
| Column | Type | Notes |
| --- | --- | --- |
| `id` | `VARCHAR(36)` PK | UUID4 |
| `case_id` | `VARCHAR(36)` FK NULL | References `investigation_cases.id` (`ON DELETE SET NULL`), indexed |
| `evidence_id` | `VARCHAR(36)` FK NULL | References `evidence.id` (`ON DELETE SET NULL`), indexed |
| `action` | `VARCHAR(64)` NOT NULL | Indexed action code (`case.created`, `evidence.uploaded`, etc.) |
| `details` | `TEXT` NOT NULL | Human-readable summary |
| `created_at` | `DATETIME` NOT NULL | Indexed UTC timestamp |

### Preservation Policy
- Archiving a case updates `status` to `archived` and blocks new evidence uploads and new log processing/reprocessing runs while preserving all linked `evidence` rows, stored files, existing normalized events, read-only analysis views, and integrity verification access.
- No SQL `ON DELETE CASCADE` is placed on `evidence`, preventing accidental bulk deletion of artifacts.

## 4. Security Posture & Limitations (Stage 0)

Implemented controls:
- Extension allowlist (`.csv`, `.json`) + UTF-8 check + null-byte rejection + actual CSV/JSON syntax parsing.
- Bounded chunked upload reading (default 10 MB, configurable via `MAX_UPLOAD_SIZE_MB`).
- Safe generated filenames (`{uuid}.{ext}`) and exclusive file creation (`open(..., "xb")`) so original evidence is never overwritten.
- Strict path confinement via `Path.resolve().is_relative_to(base_dir)`.
- Opaque `storage_reference` in API responses (no OS paths leaked).
- HTTP security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`).
- Explicit CORS allowlist for local development origins.
- Post-write SHA-256 verification on upload and on-demand verification endpoint.

Explicit Stage 0 limitations (intentionally postponed):
- No authentication, user accounts, or RBAC enforcement yet.
- No encryption at rest or digital signatures (SHA-256 provides integrity checking only).
- No tamper-evident append-only external ledger / full legal chain-of-custody attestation.
- No Alembic migration tooling yet (uses SQLAlchemy `create_all` for Stage 0 simplicity; add Alembic before schema changes across branches).

## 5. Preparing for the Future 16 Modules

Future capabilities can attach cleanly without rewriting Stage 0:
1. Add new ORM models inheriting from `app.models.base.Base` and export them from `app/models/__init__.py`.
2. Add Pydantic schemas under `backend/app/schemas/<module>.py`.
3. Put business logic (log normalization, event correlation, timeline builder, AI evidence retrieval, claim validation, report export) in `backend/app/services/<module>_service.py`.
4. Register a new router in `backend/app/api/routes/<module>.py` and mount it inside `backend/app/api/router.py`.
5. Add corresponding frontend pages under `frontend/src/pages/`, API helpers in `frontend/src/services/`, and sidebar links in `frontend/src/layouts/AppLayout.tsx`.
