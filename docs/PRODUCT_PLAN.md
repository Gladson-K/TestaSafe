# Product plan (v0.2.0 baseline, confirmed)

## Positioning
Authorized, simulation-based security validation + firewall/WAF policy assurance + compliance evidence for financial services (India-first, global-ready). Crypto/VDA scope limited to compliance/monitoring evidence (no trading/custody/investment advice).

## Architecture
- Core: `src/sentinelvault` (deterministic engine) — safe mock scenarios + static rule lint + compliance mapping + report/manifest.
- Backend: FastAPI (`backend/`) — validated API, no secrets, CORS allowlist.
- Frontend: React/Vite (`frontend/`) — scope capture, assessment, findings, export.
- Deploy: Docker Compose; hardened containers. v1 adds Postgres (RLS, encrypted), object store, OIDC/MFA RBAC, audit log.

## Delivery phases
- P0 (done in scaffold+v0.2): safe engine, lint, mapping (CERT-In/RBI/DPDP/PCI/DORA/NIST/ISO), GUI+API, Docker, tests.
- P1: auth (OIDC/MFA), tenancy/RBAC, project/run persistence, PDF export, rule-pack imports, CI/SBOM/secret-scan, threat model.
- P2: read-only SIEM/cloud/ticketing connectors (approved egress), drift alerts, VDA anomaly/compliance module (rule+explainable ML), DPDP/RBI data-flow review.
- P3: multi-tenant/MSSP, signed evidence, dashboard/trends, customer-owned-staging agent only with signed scope+kill-switch.

## Controls
AES-256-GCM at rest + TLS 1.3 in transit (target), KMS/Vault secrets, least privilege, append-only audit, SBOM/SAST/dependency/secret scans, human release gate. No real attacks; no auto-remediation.
