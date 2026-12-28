# Four-Person Team Workflow — Stage 0 & Beyond

## 1. Stage 0 Ownership Boundaries

| Developer | Primary Focus | Owned Directories |
| --- | --- | --- |
| **Person 1** | Frontend structure, layout, navigation, UI components | `frontend/src/layouts/`, `frontend/src/components/`, `frontend/src/pages/`, `frontend/src/index.css` |
| **Person 2** | Backend architecture, FastAPI routers, services, Swagger | `backend/app/api/`, `backend/app/services/`, `backend/app/core/`, `backend/app/main.py` |
| **Person 3** | Database setup, shared ORM models, schemas, integrity | `backend/app/database/`, `backend/app/models/`, `backend/app/schemas/`, `backend/app/utils/` |
| **Person 4** | Repository hygiene, Git workflow, docs, integration tests | `.gitignore`, `README.md`, `docs/`, `backend/tests/`, `frontend/src/test/` |

Shared changes affecting `docs/API_CONTRACTS.md` or `backend/app/models/` should be reviewed by all four members before merging.

## 2. Suggested Git Branching Workflow

> Note: This repository was initialized locally without creating or pushing to any remote GitHub repository. Configure a remote only when authorized by the team.

- `main` — stable, tested integration branch.
- `develop` — shared integration branch for active stage work.
- Feature branches per developer/module:
  - `feat/fe-<module-name>` (e.g., `feat/fe-timeline-view`)
  - `feat/be-<module-name>` (e.g., `feat/be-log-normalizer`)
  - `feat/db-<module-name>` (e.g., `feat/db-event-models`)
  - `docs/<topic>` or `test/<scope>`

### Recommended Pull Request Rules
1. Keep PRs scoped to one module or task.
2. Run both backend (`pytest`) and frontend (`npm test && npm run lint && npm run build`) before requesting review.
3. Never commit `storage/evidence/*`, `storage/database/*`, `.env`, or credentials.
4. Require at least one peer review when modifying shared API contracts or database models.

## 3. Adding a New Future Module (Step-by-Step)

To implement any of the 16 future modules independently:

1. **Agree on the contract** — Add endpoint details to `docs/API_CONTRACTS.md`.
2. **Database model (if needed)** — Add `backend/app/models/<module>.py` extending `Base`, export in `backend/app/models/__init__.py`.
3. **Schemas** — Add request/response models in `backend/app/schemas/<module>.py`.
4. **Service** — Put all business logic in `backend/app/services/<module>_service.py`. Keep route handlers free of SQL and parsing logic.
5. **API route** — Add `backend/app/api/routes/<module>.py` and include it in `backend/app/api/router.py`.
6. **Backend tests** — Add `backend/tests/test_<module>.py` reusing fixtures from `conftest.py`.
7. **Frontend API & types** — Add interfaces to `frontend/src/types/api.ts` and functions to `frontend/src/services/api.ts`.
8. **Frontend page** — Add `frontend/src/pages/<Module>Page.tsx`, route in `App.tsx`, and nav item in `AppLayout.tsx`.
9. **Verify end-to-end** — Test with real database data, empty states, error states, and keyboard navigation.
