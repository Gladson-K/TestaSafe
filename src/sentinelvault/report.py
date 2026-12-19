from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .compliance import map_finding
from .firewall import Finding as FirewallFinding
from .scenarios.runner import ScenarioResult


def build_report(
    scenario_results: list[ScenarioResult],
    firewall_findings: list[FirewallFinding],
    scope: dict[str, Any],
    manifest: dict[str, Any],
) -> dict[str, Any]:
    scenario_rows = [
        {
            "id": r.scenario.id,
            "name": r.scenario.name,
            "kill_chain_stage": r.scenario.kill_chain_stage,
            "detected": r.detected,
            "findings": r.findings,
            "compliance_tags": list(r.scenario.compliance_tags),
        }
        for r in scenario_results
    ]
    firewall_rows = [{**asdict(f), "compliance_clauses": map_finding(f.check)} for f in firewall_findings]
    undetected = [row for row in scenario_rows if not row["detected"]]
    high_severity_firewall = [f for f in firewall_rows if f["severity"] == "high"]
    passed = not undetected and not high_severity_firewall
    return {
        "verdict": "PASS" if passed else "FAIL",
        "authorization_and_scope": scope,
        "scenario_results": scenario_rows,
        "firewall_findings": firewall_rows,
        "summary": {
            "scenarios_run": len(scenario_rows),
            "scenarios_undetected": len(undetected),
            "firewall_findings_total": len(firewall_rows),
            "firewall_findings_high_severity": len(high_severity_firewall),
        },
        "manifest": manifest,
    }


def write_reports(report: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    jp, mp = out_dir / "report.json", out_dir / "report.md"
    jp.write_text(json.dumps(report, indent=2))

    lines = [
        f"# SentinelVault Validation Report: {'PASS ✅' if report['verdict'] == 'PASS' else 'FAIL ❌'}",
        "",
        "## Authorization & Scope",
        "```json",
        json.dumps(report["authorization_and_scope"], indent=2),
        "```",
        "",
        "## Scenario results",
        "| Scenario | Stage | Detected | Compliance tags |",
        "|---|---|---|---|",
    ]
    for row in report["scenario_results"]:
        mark = "✅" if row["detected"] else "❌ UNDETECTED"
        lines.append(
            f"| {row['name']} | {row['kill_chain_stage']} | {mark} | {', '.join(row['compliance_tags'])} |"
        )
    lines += [
        "",
        "## Firewall findings",
        "| Rule # | Check | Severity | Message | Clauses |",
        "|---|---|---|---|---|",
    ]
    for f in report["firewall_findings"]:
        lines.append(
            f"| {f['rule_seq']} | {f['check']} | {f['severity']} | {f['message']} | "
            f"{'; '.join(f['compliance_clauses'])} |"
        )
    lines += ["", "## Summary", "```json", json.dumps(report["summary"], indent=2), "```"]
    lines += ["", "## Reproducibility manifest", "```json", json.dumps(report["manifest"], indent=2), "```"]
    mp.write_text("\n".join(lines) + "\n")
    return jp, mp
