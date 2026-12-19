# Compliance mapping (engineering evidence support — not legal advice)

This project maps findings to control references to support evidence collection. It does NOT confer certification or legal compliance.

## Frameworks referenced (starter set)
- India: CERT-In Directions (2022), IT Act 2000/2008, DPDP Act 2023 (safeguards/notice), RBI Cyber Security Framework / IT Governance, SEBI CSCRF (as applicable), FIU-IND/PMLA (VDA scope - planned module).
- Global: PCI DSS v4.0.x, DORA, NIST CSF 2.0, ISO/IEC 27001, SOC 2 (TSC), GLBA/FFIEC, SOX ITGC, GDPR (safeguards), FATF R15/MiCA (VDA scope - planned).
- AI: EU AI Act (Art.50 transparency for any future generative feature), workspace `../_governance/AI-REGULATIONS.md`.

## How mapping works
`src/sentinelvault/compliance/mapper.py` maps each finding type to clause references shown in API/GUI/report. Review/version mappings against current framework text before audit use.

## Safety / scope
Authorized testing only, synthetic data only, no real exploits/scanning/live connections. See `01_product/safety_scope.md`.
