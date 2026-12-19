# Architecture (Target)

```
┌────────────────────┐      ┌──────────────────────┐
│ Scenario Library    │      │ Firewall Rule Export  │
│ (safe, synthetic     │      │ (text config: iptables,│
│  mock-target attacks)│      │  Palo Alto, Cisco ACL) │
└─────────┬───────────┘      └─────────┬────────────┘
          ▼                            ▼
┌────────────────────┐      ┌──────────────────────┐
│ Scenario Runner      │      │ Rule Parser & Linter  │
│ (runs against local   │      │ (over-permissive,      │
│  mock services only)  │      │  shadowed, segmentation│
└─────────┬───────────┘      │  violation detection)  │
          │                  └─────────┬────────────┘
          ▼                            ▼
┌───────────────────────────────────────────────────┐
│ Compliance Mapper (PCI-DSS 4.0 / DORA / GLBA / SOX  │
│ / FFIEC clause references, by finding type)          │
└─────────────────────┬───────────────────────────────┘
                       ▼
┌───────────────────────────────────────────────────┐
│ Scorecard + Report Generator (Markdown + JSON,       │
│ reproducibility manifest, authorization/scope block) │
└───────────────────────────────────────────────────┘
```

## Components
- **Scenario Library:** named, versioned scenario definitions (e.g. "credential-stuffing detection", "lateral-movement after web-app compromise", "exfiltration over DNS") that run entirely against a bundled **mock target** (synthetic login service, synthetic file share) and a bundled **mock detector** (represents the customer's EDR/SIEM rule, pluggable).
- **Rule Parser:** reads a firewall/ACL export (plain text) into a normalized rule model (source, destination, port, action, zone).
- **Linter:** rule-level checks (any/any allow, unused/shadowed rules, missing explicit deny, cardholder-data-zone exposure).
- **Compliance Mapper:** a lookup table from finding type → framework clause(s), covering PCI-DSS 4.0, DORA, GLBA, SOX, FFIEC.
- **Report Generator:** Markdown + JSON scorecard, with a manifest (tool version, timestamp, config hash) and a user-filled authorization/scope section.

## Tech choices (latest stable, checked Dec 19, 2026)
Python 3.12, Pydantic 2.14, Typer 0.29, Rich 15, PyYAML 6.0.5, pytest 9.2, Ruff 0.17, Hatchling 1.33.
