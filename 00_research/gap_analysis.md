# Gap Analysis → Product Opportunity

## Problem statement
> Mid-market banks, fintechs, and payment processors need continuous, evidenced proof that (a) their security controls actually stop realistic attacks and (b) their firewall rules enforce what compliance says they must — mapped directly to PCI-DSS, DORA, GLBA, SOX and FFIEC clauses — without enterprise BAS pricing or a multi-month professional-services engagement.

## Why now
- Two regulations with teeth took effect in the same window: <cite index="42-1">DORA (Jan 2025) and PCI-DSS 4.0 (Mar 2025)</cite>, both demanding continuous rather than annual validation.
- <cite index="28-1">SME/fintech spend on this category is moving from discretionary to mandatory</cite> because insurers want simulation evidence before underwriting.
- <cite index="57-1">Firewall rule-set complexity is a named, unsolved pain</cite> distinct from "do we have a firewall at all."

## Product thesis
Build one platform with two linked halves:
1. **Control Validation (safe, simulation-based):** run realistic, *non-destructive* attack scenarios against a sandboxed/staging copy of the environment (never production systems without explicit, scoped authorization — see `01_product/safety_scope.md`) and score whether detection/prevention controls fired.
2. **Firewall Policy Assurance:** statically analyze firewall/segmentation rule sets (as exported config, not by touching production routers) to find over-permissive rules, shadowed rules, and PCI-DSS/DORA segmentation violations — independent of vendor (Palo Alto, Fortinet, Cisco, Check Point).

Both halves emit one shared, audit-ready report mapped clause-by-clause to the frameworks in `00_research/regulatory_landscape.md`.

## Hard boundary (see `01_product/safety_scope.md`)
This product is a **testing and validation tool for environments you are authorized to test**, not an offensive hacking toolkit. It does not include or generate working exploits, malware, or code to compromise systems you don't own or haven't been contracted to test. That boundary is a feature, not a limitation — it's what lets the product ship an "evidence of authorized testing" field on every report, which enterprise BAS vendors highlight for exactly this reason (Picus markets <cite index="36-1">non-destructive, production-safe attack simulations to ensure business continuity</cite>).

## Assumptions to validate **[VALIDATE]**
- Mid-market BFSI/fintech will adopt a lighter, cheaper alternative to Picus/Cymulate/AttackIQ.
- Firewall-rule static analysis is wanted as a standalone purchase, not just a BAS feature.
- Compliance-mapped reporting is the actual purchase trigger (supported by the Cymulate case study, but one data point).
