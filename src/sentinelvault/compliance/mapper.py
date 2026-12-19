"""Compliance mapper (F7): finding type -> framework clause references.

This is a starter lookup table, not legal advice. Review and version it against the
current text of each framework before using it for an actual audit (regulations change).
"""

from __future__ import annotations

FRAMEWORK_CLAUSES: dict[str, list[str]] = {
    "any_any_allow": ["PCI-DSS 1.2 (restrict inbound/outbound to necessary traffic)", "DORA Art.9"],
    "missing_explicit_deny": ["PCI-DSS 1.2.1", "FFIEC network security expectations"],
    "shadowed_rule": ["PCI-DSS 1.2 (rule-set review)", "SOX ITGC change-control evidence"],
    "cde_exposure": [
        "PCI-DSS 1.3 (segmentation of the cardholder data environment)",
        "DORA Art.9",
        "GLBA Safeguards Rule",
    ],
    "credential_stuffing": ["PCI-DSS 8.3 (multi-factor / brute-force protection)", "GLBA Safeguards Rule"],
    "privilege_escalation": ["PCI-DSS 7.2 (least privilege)", "SOX ITGC"],
    "dns_exfiltration": ["PCI-DSS 3.4 / 10.2 (data protection & logging)", "DORA Art.10"],
    "mass_file_access": ["PCI-DSS 10.2 (audit logging)", "FFIEC business continuity"],
    "lateral_movement": ["PCI-DSS 1.3 (segmentation)", "DORA Art.9"],
}


def map_finding(finding_type: str) -> list[str]:
    return FRAMEWORK_CLAUSES.get(finding_type, ["[no mapping on file — review manually]"])
