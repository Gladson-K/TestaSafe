from sentinelvault.scenarios.detector import DetectorConfig
from sentinelvault.scenarios.runner import run_all


def test_all_six_scenarios_present() -> None:
    results = run_all()
    assert len(results) == 6
    assert {r.scenario.id for r in results} == {
        "recon",
        "credential_stuffing",
        "lateral_movement",
        "privilege_escalation",
        "data_exfiltration",
        "mass_file_access",
    }


def test_default_detector_catches_everything_with_sensible_thresholds() -> None:
    results = run_all()
    undetected = [r.scenario.id for r in results if not r.detected]
    assert undetected == [], f"should be fully detected by default config, missed: {undetected}"


def test_seeded_fault_weak_detector_misses_credential_stuffing() -> None:
    weak = DetectorConfig(failed_login_threshold=100)  # unrealistically high threshold
    results = run_all(weak)
    cred = next(r for r in results if r.scenario.id == "credential_stuffing")
    assert not cred.detected, "seeded fault: a too-high threshold should miss this attack"


def test_every_scenario_has_a_compliance_tag() -> None:
    results = run_all()
    assert all(r.scenario.compliance_tags for r in results)
