# Vision & Positioning — SentinelVault

**Tagline:** *Prove your controls hold, prove your firewall means what you think it means.*

**Vision:** Every mid-market bank, payment processor and fintech can continuously prove — to itself and to its regulator — that its security controls work and its firewall rules enforce the segmentation PCI-DSS/DORA require, without enterprise BAS budget or months of professional services.

## Target users
1. **Security/IT leads at mid-market banks, credit unions, fintechs, payment processors** (primary) — need continuous evidence, not an annual pen-test PDF.
2. **Compliance/audit teams** — need reports mapped to PCI-DSS, DORA, GLBA, SOX, FFIEC clauses, not raw scan output.
3. **MSSPs serving financial clients** — need a repeatable, white-label-able validation + firewall-review product.

## Value proposition
| For | Pain (from research) | SentinelVault gives |
|---|---|---|
| Security lead | (cite index="28-1">Regulators now compel realistic, continuous scenario testing (DORA), not annual point-in-time checks</cite> | A scheduled scenario library with a pass/fail scorecard, re-run anytime |
| Compliance lead | (cite index="38-1">Auditors expect proof, not promises</cite> | Every test and every firewall finding cites the exact framework clause |
| Network/security engineer | (cite index="57-1">Rule-set complexity is a named, unsolved restraint on the firewall market</cite> | Static analysis flags over-permissive, shadowed, and segmentation-violating rules by name |
| CFO/budget owner | Enterprise BAS pricing and services-heavy onboarding | Self-serve CLI + reports first, paid features layer on top (open-core) |

## Principles
- **Safe by construction:** simulation-only, sandboxed, never touches production (see `safety_scope.md`).
- **Compliance-native:** every finding carries a clause reference.
- **Vendor-neutral:** reads firewall configs as text; doesn't require a specific NGFW vendor.
- **Evidence-first:** every report includes a signed, timestamped, reproducible manifest.
