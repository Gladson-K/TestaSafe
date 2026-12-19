# TestaSafe (SentinelVault) — agent rules

Tier: **B** (default per workspace register; financial-security evidence tool). See `@governance/RISK-REGISTER.md` for the gate.

1. Read `@governance/AGENTS.md`, `POLICY.md`, `DATA-MAP.md`, `SECURITY-BASELINE.md`, and `AI-REGULATIONS.md` before changes to code, data, models, or release steps.
2. Data restrictions: no secrets/PII/card data/health data in prompts, logs, issues, or commits. Use only synthetic/demo data. Never send customer configs or findings to external models/services.
3. Safety boundary (non-negotiable): simulation/lint ONLY against bundled synthetic targets or user-supplied rule files. No real exploits, malware, scanning, or connections to third-party/live systems. No auto-remediation against real infrastructure.
4. Commands: `python3 -m pytest -q` (core tests), `python3 -m ruff check src tests backend`, `npm --prefix frontend run build` (after deps installed).
5. Never publish, deploy, push, or contact external services without approval. Never claim certification/legal/medical/functional-safety compliance.
6. Record AI assistance and human verification in the change description. Run focused tests/lint after edits; report files, commands, results, and risks.
