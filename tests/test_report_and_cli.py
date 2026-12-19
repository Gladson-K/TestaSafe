from pathlib import Path

from typer.testing import CliRunner

from sentinelvault.cli import app
from sentinelvault.compliance import map_finding

runner = CliRunner()


def test_compliance_mapper_has_entries_for_every_finding_type() -> None:
    for check in ["any_any_allow", "missing_explicit_deny", "shadowed_rule", "cde_exposure"]:
        clauses = map_finding(check)
        assert clauses and clauses[0] != "[no mapping on file — review manually]"


def test_unknown_finding_type_gets_review_flag() -> None:
    assert map_finding("totally_unknown_check") == ["[no mapping on file — review manually]"]


def test_demo_assess_fails_gate_on_bundled_bad_rule(tmp_path: Path) -> None:
    demo = tmp_path / "demo"
    r1 = runner.invoke(app, ["init-demo", str(demo)])
    assert r1.exit_code == 0
    r2 = runner.invoke(
        app, ["assess", "--config", str(demo / "run.yaml"), "--rules", str(demo / "firewall.rules")]
    )
    assert r2.exit_code == 1  # bundled demo rules intentionally contain an any/any allow
    assert (demo / "out" / "report.md").exists()
    assert (demo / "out" / "report.json").exists()
    assert "Authorization & Scope" in (demo / "out" / "report.md").read_text()
