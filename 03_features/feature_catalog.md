# Feature Catalog
Priority: P0 must, P1 should, P2 could.

| ID | Feature | Description | Priority | Version |
|---|---|---|---|---|
| F1 | Scenario engine | Runner for versioned, safe scenario definitions | P0 | v1 |
| F2 | Mock target | Synthetic login/file-share service for scenarios to act on | P0 | v1 |
| F3 | Mock detector | Configurable "would this be detected" rule engine | P0 | v1 |
| F4 | 6-scenario starter library | Recon, cred-stuffing, lateral move, privesc, exfil, mass-access | P0 | v1 |
| F5 | Firewall rule parser | Generic ACL text format | P0 | v1 |
| F6 | Firewall linter | Any/any, missing deny, unused rule, CDE exposure checks | P0 | v1 |
| F7 | Compliance mapper | Finding → PCI-DSS/DORA/GLBA/SOX/FFIEC clause table | P0 | v1 |
| F8 | Scorecard + reports | Markdown + JSON, pass/fail gate | P0 | v1 |
| F9 | Reproducibility manifest | Versions, seed, config hash, timestamp | P0 | v1 |
| F10 | Authorization/scope block | User-filled scope statement embedded in every report | P0 | v1 |
| F11 | Seeded-fault test suite | Known-bad configs/scenarios must fail | P1 | v1 |
| F12 | Example vendor adapters | Cisco-style + iptables-style config samples | P1 | v1 |
| F13 | Live staging SIEM/EDR integration | Real detection check, least-privilege | P1 | v2 |
| F14 | Native vendor parsers | PAN-OS, FortiGate, Check Point, AWS SG/NACL | P1 | v2 |
| F15 | Scheduling + drift alerts | Recurring runs, change detection | P1 | v2 |
| F16 | CI/CD gate | Block risky IaC firewall changes in PRs | P1 | v2 |
| F17 | Dashboard | Trends, regressions, exec view | P2 | v3 |
| F18 | Signed certificate | Auditor-facing signed artifact | P1 | v3 |
| F19 | MSSP white-label | Multi-client, branding | P2 | v3 |
