from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
import yaml
from rich.console import Console

from . import __version__
from .config import RunConfig
from .firewall import lint_rules, parse_rules
from .manifest import build_manifest
from .report import build_report, write_reports
from .scenarios.detector import DetectorConfig
from .scenarios.runner import run_all

app = typer.Typer(
    help=(
        "SentinelVault: safe, simulation-based security validation and firewall-policy "
        "assurance for financial services. SAFETY SCOPE: scenarios run only against a "
        "bundled synthetic mock target; firewall checks only parse text config you supply. "
        "This tool never connects to a live network, firewall, or third-party system."
    )
)
console = Console()

EXAMPLE_RULES = """\
# Example firewall rule export (generic text format) -- SentinelVault only reads this file.
10 allow tcp 10.0.1.0/24 10.0.2.10 443 trusted->cde   # app servers to payment API
20 allow tcp any any 22 untrusted->trusted            # intentionally bad: broad SSH access
30 allow tcp 10.0.1.0/24 10.0.2.10 443 trusted->cde    # shadowed by rule 10
40 deny any any any any any->any
"""


@app.command()
def version() -> None:
    console.print(__version__)


@app.command("init-demo")
def init_demo(folder: Annotated[Path, typer.Argument()] = Path("demo")) -> None:
    """Write a demo firewall config + run config you can use immediately."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "firewall.rules").write_text(EXAMPLE_RULES)
    cfg = RunConfig(out_dir=str(folder / "out"))
    (folder / "run.yaml").write_text(yaml.safe_dump(cfg.model_dump(), sort_keys=False))
    console.print(
        f"Demo written. Run: sentinelvault assess --config {folder / 'run.yaml'} "
        f"--rules {folder / 'firewall.rules'}"
    )


@app.command()
def assess(
    config: Annotated[Path, typer.Option("--config", "-c", exists=True)],
    rules: Annotated[Path, typer.Option("--rules", "-r", exists=True)],
) -> None:
    """Run the scenario library + firewall lint, and emit one compliance-mapped report."""
    cfg = RunConfig.model_validate(yaml.safe_load(config.read_text()))
    detector_cfg = DetectorConfig(
        failed_login_threshold=cfg.failed_login_threshold,
        mass_file_access_threshold=cfg.mass_file_access_threshold,
    )
    scenario_results = run_all(detector_cfg)
    rule_list = parse_rules(rules.read_text())
    findings = lint_rules(rule_list, cde_zone=cfg.cde_zone)

    manifest = build_manifest({"rules_file": str(rules), "num_rules": len(rule_list)})
    report = build_report(scenario_results, findings, cfg.scope.model_dump(), manifest)
    jp, mp = write_reports(report, Path(cfg.out_dir))

    for row in report["scenario_results"]:
        mark = "[green]detected[/]" if row["detected"] else "[red]UNDETECTED[/]"
        console.print(f"{mark}  {row['name']}")
    for f in report["firewall_findings"]:
        color = {"high": "red", "medium": "yellow", "low": "white"}[f["severity"]]
        console.print(f"[{color}]{f['severity'].upper()}[/] rule {f['rule_seq']}: {f['message']}")
    console.print(f"\nVerdict: {'[green]PASS[/]' if report['verdict'] == 'PASS' else '[red]FAIL[/]'}")
    console.print(f"Reports: {mp}  {jp}")
    raise typer.Exit(code=0 if report["verdict"] == "PASS" else 1)


if __name__ == "__main__":
    app()
