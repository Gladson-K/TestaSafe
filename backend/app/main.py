from __future__ import annotations

import json
import os
import re
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from sentinelvault import __version__ as CORE_VERSION
from sentinelvault.compliance import FRAMEWORK_CLAUSES, map_finding
from sentinelvault.config import RunConfig
from sentinelvault.firewall import lint_rules, parse_rules
from sentinelvault.manifest import build_manifest
from sentinelvault.report import build_report
from sentinelvault.scenarios.detector import DetectorConfig
from sentinelvault.scenarios.library import LIBRARY
from sentinelvault.scenarios.runner import run_all

from .store import audit, get_run, init_db, list_audit, list_runs, save_run


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# SentinelVault Report: {report.get('verdict')}",
        "",
        "## Authorization & Scope",
        "```json",
        json.dumps(report.get("authorization_and_scope", {}), indent=2),
        "```",
        "",
        "## Summary",
        "```json",
        json.dumps(report.get("summary", {}), indent=2),
        "```",
        "",
        "## Firewall findings",
        "| Rule | Severity | Check | Message |",
        "|---|---|---|---|",
    ]
    for f in report.get("firewall_findings", []):
        lines.append(f"| {f.get('rule_seq')} | {f.get('severity')} | {f.get('check')} | {f.get('message')} |")
    return "\n".join(lines) + "\n"


init_db()

APP_VERSION = "0.10.0"
MAX_RULES_CHARS = 200_000
NAME_RE = re.compile(r"^[A-Za-z0-9 _.\-]{0,120}$")

app = FastAPI(
    title="SentinelVault API",
    version=APP_VERSION,
    description=(
        "Safe, simulation-based security validation and firewall-policy assurance. "
        "Runs only against bundled synthetic targets and user-supplied rule text. "
        "No network scanning, no exploits, no connections to third-party systems."
    ),
)

_origins_raw = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:8080")
_origins = [o.strip() for o in _origins_raw.split(",") if o.strip()]
API_KEY = os.getenv("SV_API_KEY", "")  # optional; when set, write endpoints require it
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization", "X-API-Key"],
)


def require_api_key(x_api_key: str | None) -> None:
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


init_db()


class AssessRequest(BaseModel):
    rules_text: str = Field(..., min_length=1, max_length=MAX_RULES_CHARS)
    cde_zone: str = Field(default="cde", max_length=64)
    failed_login_threshold: int = Field(default=5, ge=1, le=100)
    mass_file_access_threshold: int = Field(default=20, ge=1, le=1000)
    authorized_by: str = Field(default="UNFILLED — name/title of authorizer", max_length=200)
    environment: str = Field(default="bundled mock target (no production systems)", max_length=200)
    date_range: str = Field(default="one-off run", max_length=120)
    notes: str = Field(default="", max_length=1000)
    profile: str = Field(default="all", max_length=40)

    @field_validator("cde_zone", "authorized_by", "environment", "date_range", "profile")
    @classmethod
    def _safe_text(cls, v: str) -> str:
        if not NAME_RE.match(v):
            raise ValueError("field contains unsupported characters")
        return v


class LintRequest(BaseModel):
    rules_text: str = Field(..., min_length=1, max_length=MAX_RULES_CHARS)
    cde_zone: str = Field(default="cde", max_length=64)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": APP_VERSION, "core_version": CORE_VERSION}


@app.get("/api/meta")
def meta() -> dict[str, Any]:
    return {
        "name": "SentinelVault",
        "version": APP_VERSION,
        "core_version": CORE_VERSION,
        "safety": "synthetic-target simulation + static rule lint only; no live scanning/exploits",
        "profiles": ["all", "india_fintech", "pci_dss", "dora_nist"],
        "auth": {"api_key_required": bool(API_KEY)},
    }


@app.get("/api/scenarios")
def scenarios() -> list[dict[str, Any]]:
    return [
        {
            "id": s.id,
            "name": s.name,
            "description": s.description,
            "kill_chain_stage": s.kill_chain_stage,
            "compliance_tags": list(s.compliance_tags),
        }
        for s in LIBRARY
    ]


@app.get("/api/frameworks")
def frameworks() -> dict[str, list[str]]:
    return FRAMEWORK_CLAUSES


@app.post("/api/lint")
def lint(req: LintRequest, x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
    require_api_key(x_api_key)
    audit("api","lint",{"rules_len":len(req.rules_text),"cde_zone":req.cde_zone})
    try:
        rule_list = parse_rules(req.rules_text)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid rules: {e}") from e
    findings = lint_rules(rule_list, cde_zone=req.cde_zone)
    return {
        "rules_count": len(rule_list),
        "findings": [
            {**f.__dict__, "compliance_clauses": map_finding(f.check)} for f in findings
        ],
        "summary": {
            "total": len(findings),
            "high": sum(1 for f in findings if f.severity == "high"),
            "medium": sum(1 for f in findings if f.severity == "medium"),
            "low": sum(1 for f in findings if f.severity == "low"),
        },
    }


@app.post("/api/assess")
def assess(req: AssessRequest, x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
    require_api_key(x_api_key)
    try:
        rule_list = parse_rules(req.rules_text)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid rules: {e}") from e
    cfg = RunConfig(
        failed_login_threshold=req.failed_login_threshold,
        mass_file_access_threshold=req.mass_file_access_threshold,
        cde_zone=req.cde_zone,
    )
    detector_cfg = DetectorConfig(
        failed_login_threshold=cfg.failed_login_threshold,
        mass_file_access_threshold=cfg.mass_file_access_threshold,
    )
    scenario_results = run_all(detector_cfg)
    findings = lint_rules(rule_list, cde_zone=cfg.cde_zone)
    manifest = build_manifest({"num_rules": len(rule_list), "source": "api", "profile": req.profile})
    scope = {
        "authorized_by": req.authorized_by,
        "environment": req.environment,
        "date_range": req.date_range,
        "notes": req.notes,
        "profile": req.profile,
    }
    report = build_report(scenario_results, findings, scope, manifest)
    profile_map = {
        "india_fintech": ["CERT-In", "RBI", "SEBI", "DPDP", "PCI-DSS"],
        "pci_dss": ["PCI-DSS"],
        "dora_nist": ["DORA", "NIST", "ISO 27001"],
    }
    wanted = profile_map.get(req.profile)
    if wanted:
        for f in report["firewall_findings"]:
            clauses = [
                c for c in f.get("compliance_clauses", [])
                if any(w.lower() in c.lower() for w in wanted)
            ]
            f["compliance_clauses"] = clauses or f.get("compliance_clauses", [])
        report["profile_focus"] = wanted
    report["app_version"] = APP_VERSION
    for f in report["firewall_findings"]:
        f.setdefault("compliance_clauses", map_finding(f["check"]))
    run_id = save_run(report, scope)
    report["run_id"] = run_id
    audit(
        req.authorized_by or "unknown",
        "assess",
        {"run_id": run_id, "verdict": report["verdict"], "profile": req.profile},
    )
    return report


@app.get("/api/runs")
def runs(limit: int = 20) -> list[dict[str, Any]]:
    return list_runs(limit=max(1, min(limit, 100)))


@app.get("/api/runs/{run_id}")
def run_detail(run_id: int) -> dict[str, Any]:
    r = get_run(run_id)
    if not r:
        raise HTTPException(status_code=404, detail="Run not found")
    return r


@app.get("/api/runs/{run_id}/report.md")
def run_markdown(run_id: int) -> dict[str, str]:
    r = get_run(run_id)
    if not r:
        raise HTTPException(status_code=404, detail="Run not found")
    return {"markdown": render_markdown(r)}


@app.get("/api/frameworks/summary")
def frameworks_summary() -> dict[str, Any]:
    # counts for UI
    return {k: len(v) for k, v in FRAMEWORK_CLAUSES.items()}


@app.get("/api/audit")
def audit_log(limit: int = 50) -> list[dict[str, Any]]:
    return list_audit(limit=max(1, min(limit, 200)))

@app.get("/api/auth/status")
def auth_status(x_api_key: str | None = Header(default=None)) -> dict[str, Any]:
    return {"api_key_required": bool(API_KEY), "authenticated": (not API_KEY) or (x_api_key == API_KEY)}

