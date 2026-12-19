# AI use — TestaSafe (SentinelVault)

## Current use
AI-assisted ("vibe") coding used to draft code/docs/tests. Core product logic is deterministic (rule linting, scenario simulation against bundled synthetic mock, compliance mapping). No LLM is used at runtime in v0.2.0.

## Disclosure
This file discloses AI-assisted development. Any future user-facing generative/chat feature must add in-product Article 50 (EU AI Act) disclosure/labeling and human confirmation before acting on AI output.

## Data rules
No secrets, PII, cardholder data, credentials, health data, or customer production configs sent to models or external services. Use synthetic/demo data only. See `../_governance/DATA-MAP.md`.

## Human oversight
A named human reviews AI output before merge/release, verifies behavior against tests and this spec, and signs off release gates. AI output is not evidence of correctness, security, or legal compliance.

## Legal screening
Tier B (default) per `../_governance/RISK-REGISTER.md`. Relevant obligations mapped in `../_governance/AI-REGULATIONS.md` (EU AI Act, GDPR/DPDP, CERT-In/RBI/SEBI, PCI-DSS, DORA, NIS2, FIU-IND/PMLA/FATF as applicable). Engineering controls only, not legal advice.
