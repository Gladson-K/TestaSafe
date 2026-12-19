"""Mock detector: stands in for 'would the customer's SIEM/EDR catch this'.

Rules are simple and explicit on purpose -- in v2 this is replaced by a real, read-only
integration against a staging SIEM/EDR; the interface (`detect`) stays the same.
"""

from __future__ import annotations

from dataclasses import dataclass

from .mock_target import MockEnvironment


@dataclass(slots=True)
class DetectorConfig:
    failed_login_threshold: int = 5
    privilege_escalation_monitored: bool = True
    dns_exfil_monitored: bool = True
    mass_file_access_threshold: int = 20
    lateral_movement_zones: int = 2  # distinct top-level share paths = lateral movement


class MockDetector:
    def __init__(self, config: DetectorConfig | None = None) -> None:
        self.config = config or DetectorConfig()

    def detect(self, env: MockEnvironment) -> list[str]:
        findings: list[str] = []
        for user, count in env.failed_logins.items():
            if count >= self.config.failed_login_threshold:
                findings.append(f"credential_stuffing:{user}")
        if self.config.privilege_escalation_monitored:
            for user, level in env.sessions.items():
                if level == "admin":
                    findings.append(f"privilege_escalation:{user}")
        if self.config.dns_exfil_monitored and len(env.dns_queries) >= 3:
            findings.append("dns_exfiltration")
        if len(env.files_accessed) >= self.config.mass_file_access_threshold:
            findings.append("mass_file_access")
        top_level_shares = {f.split("/")[2] for f in env.files_accessed if f.count("/") >= 2}
        if len(top_level_shares) >= self.config.lateral_movement_zones:
            findings.append("lateral_movement")
        return findings
