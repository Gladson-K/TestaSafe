"""Compliance mapper (F7): finding type -> framework clause references.

Starter lookup table for evidence mapping — NOT legal advice or certification.
Review and version against current framework text before any audit use.
"""

from __future__ import annotations

FRAMEWORK_CLAUSES: dict[str, list[str]] = {
    "any_any_allow": [
        "PCI-DSS 4.0 1.2.1/1.3.1 (restrict traffic to necessary)",
        "DORA Art.9 (ICT protection/prevention)",
        "NIST CSF 2.0 PR.IR-1 (network protection)",
        "ISO 27001 A.8.20 (network security)",
        "CERT-In Directions (network security/logging)",
        "RBI Cyber Security Framework (network segmentation/monitoring)",
    ],
    "missing_explicit_deny": [
        "PCI-DSS 4.0 1.2.1 (deny by default)",
        "FFIEC network security expectations",
        "NIST CSF 2.0 PR.IR-1",
        "ISO 27001 A.8.20",
        "RBI IT Governance (access/network controls)",
    ],
    "shadowed_rule": [
        "PCI-DSS 4.0 1.2.7 (review rule sets periodically)",
        "SOX ITGC (change-control evidence)",
        "ISO 27001 A.8.9 (configuration management)",
        "NIST CSF 2.0 ID.RA-1 (asset/config visibility)",
    ],
    "cde_exposure": [
        "PCI-DSS 4.0 1.3/1.4 (CDE segmentation/isolation)",
        "DORA Art.9 (ICT protection)",
        "GLBA Safeguards Rule",
        "NIST CSF 2.0 PR.DS-5 (data leakage protection)",
        "ISO 27001 A.8.22 (segregation)",
        "DPDP Act 2023 (reasonable security safeguards for personal data)",
    ],
    "credential_stuffing": [
        "PCI-DSS 4.0 8.3.4/8.3.6 (MFA/brute-force protection)",
        "GLBA Safeguards Rule",
        "NIST CSF 2.0 PR.AA-3 (authentication)",
        "ISO 27001 A.8.5 (secure authentication)",
        "CERT-In Directions (incident readiness/logging)",
        "RBI/SEBI cyber resilience (access control & monitoring)",
    ],
    "privilege_escalation": [
        "PCI-DSS 4.0 7.2 (least privilege)",
        "SOX ITGC",
        "NIST CSF 2.0 PR.AA-5 (least privilege)",
        "ISO 27001 A.8.2 (privileged access)",
        "RBI IT Governance (privileged access control)",
    ],
    "dns_exfiltration": [
        "PCI-DSS 4.0 3.4/10.2 (data protection & logging)",
        "DORA Art.10 (detection)",
        "NIST CSF 2.0 DE.CM-1/PR.DS (monitoring/data protection)",
        "ISO 27001 A.8.16 (monitoring)",
        "CERT-In Directions (log retention/incident detection)",
        "DPDP Act 2023 (breach prevention/safeguards)",
    ],
    "mass_file_access": [
        "PCI-DSS 4.0 10.2 (audit logging)",
        "FFIEC (anomaly monitoring)",
        "NIST CSF 2.0 DE.AE-2 (anomaly analysis)",
        "ISO 27001 A.8.15 (logging)",
        "CERT-In Directions (180-day logs/incident reporting readiness)",
        "RBI/SEBI (monitoring & alerting)",
    ],
    "lateral_movement": [
        "PCI-DSS 4.0 1.3 (segmentation)",
        "DORA Art.9",
        "NIST CSF 2.0 PR.IR-1 (segmentation)",
        "ISO 27001 A.8.22",
        "RBI Cyber Security Framework (segmentation)",
    ],
}


def map_finding(finding_type: str) -> list[str]:
    return FRAMEWORK_CLAUSES.get(finding_type, ["[no mapping on file — review manually]"])
