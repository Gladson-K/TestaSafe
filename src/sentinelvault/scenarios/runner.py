from __future__ import annotations

from dataclasses import dataclass

from .detector import DetectorConfig, MockDetector
from .library import LIBRARY, Scenario
from .mock_target import MockEnvironment


@dataclass(slots=True)
class ScenarioResult:
    scenario: Scenario
    detected: bool
    findings: list[str]


def run_all(detector_config: DetectorConfig | None = None) -> list[ScenarioResult]:
    detector = MockDetector(detector_config)
    results = []
    for scenario in LIBRARY:
        env = MockEnvironment()
        scenario.run(env)
        findings = detector.detect(env)
        results.append(ScenarioResult(scenario, detected=len(findings) > 0, findings=findings))
    return results
