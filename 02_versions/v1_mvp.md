# Version 1 (MVP) — "Prove It, Safely"

**Goal:** a working CLI that runs a safe scenario library against a bundled mock target, lints a sample firewall config, and produces one compliance-mapped report. 8-10 week scope.

## Scope (IN)
- CLI: `sentinelvault scenario run`, `sentinelvault firewall lint`, `sentinelvault report build`
- 6 scenario definitions covering common kill-chain stages (recon, credential stuffing, lateral movement, privilege escalation, data exfiltration, ransomware-style mass file access) — all against the bundled mock target
- Mock detector with configurable detection rules (represents "your SIEM/EDR would or wouldn't catch this")
- Firewall rule parser for a simple, documented ACL text format + example Cisco-style and iptables-style adapters
- Linter checks: any/any allow, missing explicit deny, unused rule, cardholder-data-zone exposure
- Compliance mapping table: PCI-DSS 4.0, DORA, GLBA, SOX, FFIEC
- Scorecard + Markdown/JSON report with reproducibility manifest and an authorization/scope block
- Seeded-fault test suite (known-bad firewall rules and known-undetected scenarios must be caught)

## Scope (OUT, deferred)
- Real EDR/SIEM/firewall live integration (v2)
- Palo Alto/Fortinet/Check Point native config parsers (v2, start with generic + 2 examples in v1)
- Scheduling, dashboard, multi-user (v3)
- Any live-network or production-system connectivity (explicitly never default-on; v2+ with legal/security review)

## Success criteria
| Metric | Target |
|---|---|
| Time to first report on the bundled demo | < 15 minutes |
| Scenarios implemented | ≥ 6, each mapped to ≥ 1 compliance clause |
| Seeded-fault catch rate | 100% |
| Compliance frameworks covered | PCI-DSS 4.0, DORA, GLBA, SOX, FFIEC |

## Milestones
1. Wk 1-2: scenario engine + mock target/detector
2. Wk 3-4: firewall parser + linter
3. Wk 5-6: compliance mapper + report generator
4. Wk 7-8: seeded-fault test suite, CLI polish
5. Wk 9-10: docs, pilot with 2-3 design partners **[VALIDATE]**
