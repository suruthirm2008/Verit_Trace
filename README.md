# Evidence-Grounded AI Digital Forensics — Stage 0 Foundation

Stage 0 provides a clean, working, modular application foundation for **Evidence-Grounded AI Digital Forensics** (Hackathon Comeback 2027), built for parallel extension by a four-person team.

> **Important Scope Notice (Stage 0)**
> This repository implements **only** the Stage 0 foundation: case management, safe CSV/JSON evidence ingestion, SHA-256 integrity hashing and verification, real activity logging, dashboard summaries, team structure placeholders, and system settings.
>
> Stage 0 does **not** include authentication/RBAC, encryption at rest, digital signatures, AI/LLM features, automated log parsing, or any of the 16 advanced forensic analysis modules. SHA-256 hashing is used strictly as an **integrity check**, not encryption.

---

## Tech Stack

| Layer | Technology |
| --- | --- |
| Frontend | React 19, Vite, TypeScript, Tailwind CSS v4, React Router, Lucide Icons, Recharts |
| Backend | Python 3.14.2, FastAPI, Pydantic v2, SQLAlchemy 2.x, Uvicorn |
| Database | SQLite (with `PRAGMA foreign_keys=ON` and WAL journaling) |
| Integrity & Security | Python `hashlib` (SHA-256), bounded upload streaming, content validation, path confinement |
| Testing | Pytest + FastAPI TestClient (backend), Vitest + Testing Library (frontend) |

---

## Prerequisites

- **Python** 3.14.x (64-bit; verified on Python 3.14.2, GIL enabled)
- **Node.js** 20+ (verified on Node.js 24.19.0) and **npm** (verified on 11.17.0)
- **Git** (verified on 2.55.0)

---

## Project Structure

```text
Evidence-Grounded-AI-Digital-Forensics/
├── backend/
│   ├── app/
│   │   ├── api/            # Aggregated router & route handlers
│   │   ├── core/           # Settings, exceptions, logging config
│   │   ├── database/       # Engine, sessions, schema initialization
│   │   ├── models/         # SQLAlchemy ORM models (Case, Evidence, ActivityLog)
│   │   ├── schemas/        # Pydantic request/response contracts
│   │   ├── services/       # Business logic separated from HTTP routes
│   │   ├── utils/          # SHA-256 hashing, validation, safe storage, UTC time
│   │   └── main.py         # FastAPI app factory & security middleware
│   ├── tests/              # Isolated pytest test suite
│   ├── .env.example
│   ├── pytest.ini
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/     # Reusable dialogs, badges, toasts, state panels
│   │   ├── hooks/          # Page title & localStorage UI preferences
│   │   ├── layouts/        # Responsive sidebar, header, breadcrumbs
│   │   ├── pages/          # 8 Stage 0 application pages
│   │   ├── services/       # Typed REST API client
│   │   ├── test/           # Vitest setup & frontend tests
│   │   ├── types/          # Shared TypeScript API contracts
│   │   ├── utils/          # Formatting helpers
│   │   ├── App.tsx         # Route definitions
│   │   ├── index.css       # Dark cybersecurity design tokens & styles
│   │   └── main.tsx
│   ├── .env.example
│   ├── index.html
│   ├── package.json
│   ├── tsconfig.json
│   └── vite.config.ts
├── storage/
│   ├── database/           # Local SQLite database (gitignored)
│   └── evidence/           # Isolated evidence vault (gitignored)
├── docs/
│   ├── ARCHITECTURE.md
│   ├── API_CONTRACTS.md
│   ├── TEAM_WORKFLOW.md
│   └── STAGE_0_COMPLETION.md
├── .gitignore
└── README.md
```

---

## Windows PowerShell Setup & Run Instructions

### 1. Backend Setup (Create Virtual Environment & Install Packages)

Open PowerShell in the project root directory:

```powershell
python -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install --upgrade pip
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

### 2. Frontend Setup

In PowerShell:

```powershell
Push-Location frontend
npm install
Pop-Location
```

### 3. Start the FastAPI Backend

In PowerShell terminal #1 (from project root):

```powershell
Push-Location backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- Backend API base URL: `http://127.0.0.1:8000/api`
- Interactive Swagger UI: `http://127.0.0.1:8000/docs`
- Health endpoint: `http://127.0.0.1:8000/api/health`

### 4. Start the React Frontend

In PowerShell terminal #2 (from project root):

```powershell
Push-Location frontend
npm run dev
```

- Application URL: `http://localhost:5173`
- Vite automatically proxies `/api/*` requests to `http://127.0.0.1:8000/api/*`.

---

## Where Data Is Stored

| Artifact | Location (relative to repo root) | Tracked in Git? |
| --- | --- | --- |
| SQLite Database | `storage/database/forensics.db` | **No** (gitignored) |
| Uploaded Evidence Files | `storage/evidence/{case_id}/{evidence_id}/{uuid}.{csv\|json}` | **No** (gitignored) |
| Optional Backend Env | `backend/.env` (copy from `backend/.env.example`) | **No** (gitignored) |

Uploaded files are stored **outside** `frontend/` and are never mounted as static public files. Original user-supplied filenames are sanitized and saved strictly as database metadata.

---

## Running Automated Tests

### Backend Tests (Pytest)

```powershell
Push-Location backend
.\.venv\Scripts\python.exe -m pytest
Pop-Location
```

### Frontend Tests & Type/Build Verification

```powershell
Push-Location frontend
npm test
npm run lint
npm run build
Pop-Location
```

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System design, database schema, security posture, and future 16-module extensibility
- [docs/API_CONTRACTS.md](docs/API_CONTRACTS.md) — Full Stage 0 REST API contract reference
- [docs/TEAM_WORKFLOW.md](docs/TEAM_WORKFLOW.md) — Four-person folder ownership, Git branching, and adding new modules
- [docs/STAGE_0_COMPLETION.md](docs/STAGE_0_COMPLETION.md) — Completion checklist and Stage 0 verification notes
