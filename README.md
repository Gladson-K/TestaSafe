# SentinelVault (TestaSafe) — Security Validation & Firewall Assurance (FinTech)

**Safety scope (read first):** defensive, simulation-based validation only. Scenarios run against a bundled in-memory synthetic target; firewall checks statically lint user-supplied rule text. No exploits/malware, no scanning, no connections to live/third-party systems, no auto-remediation. See `01_product/safety_scope.md`. Not certification/legal advice.

## Quick start (CLI)
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
sentinelvault init-demo demo
sentinelvault assess --config demo/run.yaml --rules demo/firewall.rules
python -m pytest -q
```

## GUI + API (local)
```bash
# backend
python -m venv .venv && source .venv/bin/activate
pip install -r backend/requirements.txt -e .
PYTHONPATH=src:backend uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000

# frontend (separate shell)
cd frontend && npm install && npm run dev
# open http://localhost:5173
```

## Docker (frontend + backend)
```bash
docker compose up --build
# GUI: http://localhost:8080   API: http://localhost:8000/api/health
```
Dev/hot-reload: `docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build` (GUI on :5173).

## What’s in v0.2.0
- Core (Python): 6 safe simulation scenarios, mock target/detector, firewall rule linter (any/any, missing deny, shadowed, CDE exposure), compliance mapper (PCI-DSS, DORA, NIST CSF, ISO 27001, CERT-In, RBI/SEBI, DPDP, GLBA/FFIEC, SOX), JSON/Markdown report + manifest, authorization/scope block.
- API: FastAPI (`/api/health`, `/api/assess`, `/api/frameworks`) with input validation/size limits.
- GUI: React/Vite dashboard to run assessments, view findings/mapping, download JSON evidence report.
- Docker: hardened containers (non-root backend, read-only FS, dropped caps, no-new-privileges).

## Governance / compliance (India + global)
Tier B (workspace governance). See `AGENTS.md`, `AI-USE.md`, `docs/COMPLIANCE.md`, and `_governance/*`. Design inputs: CERT-In 2022, IT Act/DPDP (India), RBI/SEBI CSCRF (as applicable), PCI DSS 4.0, DORA, NIST CSF/800-53, ISO 27001, SOC 2, GDPR, FIU-IND/PMLA/FATF (VDA module planned). Engineering controls only; obtain qualified legal review before launch.

## Repo / branch model
`main <- develop <- dev/versionX.Y` (+ `feat/versionX.Y`, `test/versionX.Y`, `rule/versionX.Y` for work streams). No secrets/PII/customer data in repo.
