# Version 2 — "Connect It"
- Live (read-only, least-privilege) integration with a staging SIEM/EDR to check real detection, not just the mock detector
- Native parsers for Palo Alto PAN-OS, Fortinet FortiGate, Check Point, AWS Security Groups/NACLs
- Scheduling (recurring validation runs) and drift alerts (rule or detection coverage changed since last run)
- Expanded scenario library (15-20), including fintech-specific flows (payment-API abuse, insider-threat data movement)
- Authorization workflow (signed scope approval before any live-environment run)
- CI/CD integration (gate infra-as-code firewall changes in a pull request)
