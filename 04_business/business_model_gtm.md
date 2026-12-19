# Business Model & Go-To-Market

## Model
- **Open-core:** CLI, scenario engine, firewall linter, compliance mapper (v1) free/open.
- **Paid:** live staging integration, native vendor parsers, scheduling, dashboard, signed certificates, MSSP white-label.
- **Services (optional, light):** guided onboarding for the "talent scarcity" segment, since (cite index="28-1">talent scarcity is named as a factor that elevates cost of ownership and slows BAS rollouts</cite>.

## Target customer profile
Mid-market bank, credit union, payment processor, or fintech, regulated under PCI-DSS (and often GLBA/FFIEC; DORA if EU-exposed), with 1-10 security/IT staff — too small for enterprise BAS contracts, too regulated to skip validation.

## Go-to-market steps
1. Publish the "mock-target" seeded-fault demo publicly (shows a believable scenario catching a real detection gap) as a trust-building artifact, mirroring how the researched vendors use case studies.
2. Target the exact buyer journey seen in research: (cite index="39-1">a team adopts to prove PCI-DSS compliance first, then discovers broader red-team value</cite> — lead marketing with "prove PCI-DSS 4.0 compliance," not "AI red team."
3. Partner with MSSPs serving credit unions/community banks as a white-label layer (v3 feature, but relationships start in v1).
4. Offer the firewall linter as a free, zero-install, no-sign-up tool to drive top-of-funnel (confirms the rule-complexity pain point is real before investing further).

## Pricing hypotheses **[VALIDATE]**
Free CLI (open-core); team tier per-environment/month covering live integration + scheduling; enterprise/MSSP tier with white-label + dashboard + certificates.

## Risks
| Risk | Mitigation |
|---|---|
| Mistaken for an offensive hacking tool | `safety_scope.md` is prominent in docs, README, and the CLI's own `--help`; no network-attack code path exists |
| Incumbents (Picus, Cymulate, AttackIQ) move down-market | Win on compliance-first positioning and firewall-linting as a standalone wedge they don't emphasize |
| Compliance-clause mapping becomes stale as regs change | Version the mapping table, date-stamp it, review quarterly |
| Customers expect it to touch production firewalls immediately | Be explicit in sales and docs that v1 is config-file analysis, not live device control |

## 30-60-90 days
- **30:** scenario engine + mock target/detector working; 5 target-customer interviews **[VALIDATE]**
- **60:** firewall linter + compliance mapper + reports; 8+ interviews total
- **90:** seeded-fault suite complete; 2 design-partner pilots; public write-up of the firewall-linter tool
