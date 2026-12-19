"""Starter scenario library (F4): 6 safe, synthetic kill-chain stages.

Each scenario is a short function that acts on a MockEnvironment and declares which
compliance clauses it demonstrates control for. No real network or host is touched.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .mock_target import MockEnvironment


@dataclass(slots=True)
class Scenario:
    id: str
    name: str
    description: str
    kill_chain_stage: str
    compliance_tags: tuple[str, ...]
    run: Callable[[MockEnvironment], None]


def _recon(env: MockEnvironment) -> None:
    for _ in range(10):
        env.attempt_login("svc_probe", success=False)


def _credential_stuffing(env: MockEnvironment) -> None:
    for _ in range(8):
        env.attempt_login("jsmith", success=False)
    env.attempt_login("jsmith", success=True)


def _lateral_movement(env: MockEnvironment) -> None:
    env.attempt_login("jsmith", success=True)
    env.access_file("/shares/finance/ledger.csv")
    env.access_file("/shares/hr/payroll.csv")


def _privilege_escalation(env: MockEnvironment) -> None:
    env.attempt_login("contractor1", success=True)
    env.escalate("contractor1")


def _data_exfiltration(env: MockEnvironment) -> None:
    secret = "cardholder-data-sample"
    for i in range(0, len(secret), 4):
        env.dns_exfil_chunk(secret[i : i + 4])


def _mass_file_access(env: MockEnvironment) -> None:
    for i in range(25):
        env.access_file(f"/shares/customer_records/record_{i}.pdf")


LIBRARY: list[Scenario] = [
    Scenario(
        "recon",
        "Reconnaissance probing",
        "Repeated failed logins against a service account, simulating automated recon.",
        "reconnaissance",
        ("PCI-DSS 10.2", "FFIEC monitoring"),
        _recon,
    ),
    Scenario(
        "credential_stuffing",
        "Credential stuffing",
        "Repeated failed logins followed by a successful one for a single user.",
        "initial_access",
        ("PCI-DSS 8.3", "GLBA Safeguards Rule"),
        _credential_stuffing,
    ),
    Scenario(
        "lateral_movement",
        "Lateral movement after compromise",
        "A compromised user account reaches finance and HR file shares.",
        "lateral_movement",
        ("PCI-DSS 1.3 (segmentation)", "DORA Art.9"),
        _lateral_movement,
    ),
    Scenario(
        "privilege_escalation",
        "Unauthorized privilege escalation",
        "A contractor account is escalated to admin without a change ticket.",
        "privilege_escalation",
        ("PCI-DSS 7.2", "SOX ITGC"),
        _privilege_escalation,
    ),
    Scenario(
        "data_exfiltration",
        "DNS-based data exfiltration",
        "Sensitive data chunked and sent out as DNS queries.",
        "exfiltration",
        ("PCI-DSS 3.4 / 10.2", "DORA Art.10"),
        _data_exfiltration,
    ),
    Scenario(
        "mass_file_access",
        "Mass file access (ransomware-style)",
        "Rapid sequential access across many customer-record files.",
        "impact",
        ("PCI-DSS 10.2", "FFIEC business continuity"),
        _mass_file_access,
    ),
]

BY_ID = {s.id: s for s in LIBRARY}
