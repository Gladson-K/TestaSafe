# SentinelVault (v0.1.0) — Security Validation & Firewall Assurance for Financial Services

**Safety scope — read first:** this project is a safe, simulation-based testing tool. It runs
scenario logic only against a bundled, in-memory synthetic target; it reads firewall rules only
from a text file you supply. It never attacks, scans, or connects to a real network, firewall, or
third-party system. See `docs/safety_scope.md`. Treat it as a scaffold for building a real BAS /
firewall-assurance product, not as a finished, vetted security product.

## Quick start (Python 3.12+)
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
sentinelvault init-demo demo
sentinelvault assess --config demo/run.yaml --rules demo/firewall.rules   # demo FAILS on purpose
pytest
```

## Latest stack (checked Dec 19, 2026)
Python 3.12, Pydantic 2.14, Typer 0.29, Rich 15, PyYAML 6.0.5, pytest 9.2, Ruff 0.17, Hatchling 1.33.

## v1 features implemented
| ID | Feature | Where |
|---|---|---|
| F1-F4 | Scenario engine, mock target/detector, 6-scenario library | `scenarios/` |
| F5-F6 | Firewall rule parser + linter (any/any, missing deny, shadowed, CDE exposure) | `firewall/` |
| F7 | Compliance mapper (PCI-DSS 4.0 / DORA / GLBA / SOX / FFIEC) | `compliance/mapper.py` |
| F8 | Scorecard + Markdown/JSON reports | `report.py` |
| F9 | Reproducibility manifest | `manifest.py` |
| F10 | Authorization/scope block in every report | `config.py`, `report.py` |
| F11 | Seeded-fault test suite | `tests/` |
| F12 | Example rule file | `examples/firewall_good.rules` |

## What's not real yet
- No live SIEM/EDR integration (the "detector" is a configurable mock — v2 F13)
- No native Palo Alto/Fortinet/Check Point config parsers, only the generic text format (v2 F14)
- Compliance clause mapping is a starter table for illustration — have compliance/legal review
  and version it before relying on it for an actual audit

## Before building further
Fill in `authorized_by` / `environment` / `date_range` in `run.yaml`'s `scope:` block for any
real run — this field exists precisely so every report states what was authorized and by whom.
