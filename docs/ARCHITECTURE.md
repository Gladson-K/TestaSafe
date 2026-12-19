# Architecture (v0.2.0)

## Safety boundary (enforced)
- Simulation runs only against bundled synthetic mock target (`src/sentinelvault/scenarios/mock_target.py`).
- Firewall checks are static lint over user-supplied rule text (`src/sentinelvault/firewall/`).
- No network scanning, no exploit payloads, no connections to live/third-party systems, no auto-remediation.

## Components
- `src/sentinelvault/` — core deterministic engine (scenarios, lint, compliance mapping, report, manifest).
- `backend/` — FastAPI wrapper exposing `/api/health`, `/api/assess`, `/api/frameworks`; validates input; returns report JSON.
- `frontend/` — React/Vite GUI: scope/authorization capture, rule input, run assessment, view findings/mapping, download JSON report.
- `docker-compose.yml` — runs backend+frontend; backend is read-only, no caps, no-new-privileges.

## Data flow
Browser -> (nginx/Vite proxy) -> FastAPI `/api/assess` -> sentinelvault engine -> JSON report -> browser.
No DB in v0.2.0 (stateless). Planned v1: Postgres (RLS, encrypted) + object store + auth/RBAC/audit log.

## Security controls (v0.2.0)
- Input validation/size limits (Pydantic, max rule size).
- CORS allowlist via env. No credentials stored.
- Container hardening: non-root backend, read-only FS, dropped caps, no-new-privileges.
- Deterministic outputs + manifest hash for reproducibility.
- Compliance mapping is evidence-support only (not certification/legal advice).
