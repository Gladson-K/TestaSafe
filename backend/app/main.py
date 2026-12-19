from __future__ import annotations

import os
import re
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from sentinelvault import __version__
from sentinelvault.compliance import FRAMEWORK_CLAUSES, map_finding
from sentinelvault.config import RunConfig
from sentinelvault.firewall import lint_rules, parse_rules
from sentinelvault.manifest import build_manifest
from sentinelvault.report import build_report
from sentinelvault.scenarios.detector import DetectorConfig
from sentinelvault.scenarios.runner import run_all

MAX_RULES_CHARS = 200_000
NAME_RE = re.compile(r"^[A-Za-z0-9 _.\-]{0,120}$")

app = FastAPI(
    title="SentinelVault API",
    version=__version__,
    description=(
        "Safe, simulation-based security validation and firewall-policy assurance. "
        "Runs only against bundled synthetic targets and user-supplied rule text. "
        "No network scanning, no exploits, no connections to third-party systems."
    ),
)

_origins_raw = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:8080")
_origins = [o.strip() for o in _origins_raw.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)


class AssessRequest(BaseModel):
    rules_text: str = Field(..., min_length=1, max_length=MAX_RULES_CHARS)
    cde_zone: str = Field(default="cde", max_length=64)
    failed_login_threshold: int = Field(default=5, ge=1, le=100)
    mass_file_access_threshold: int = Field(default=20, ge=1, le=1000)
    authorized_by: str = Field(default="UNFILLED — name/title of authorizer", max_length=200)
    environment: str = Field(default="bundled mock target (no production systems)", max_length=200)
    date_range: str = Field(default="one-off run", max_length=120)
    notes: str = Field(default="", max_length=1000)

    @field_validator("cde_zone", "authorized_by", "environment", "date_range")
    @classmethod
    def _safe_text(cls, v: str) -> str:
        if not NAME_RE.match(v):
            raise ValueError("field contains unsupported characters")
        return v


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.get("/api/frameworks")
def frameworks() -> dict[str, list[str]]:
    return FRAMEWORK_CLAUSES


@app.post("/api/assess")
def assess(req: AssessRequest) -> dict[str, Any]:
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
    manifest = build_manifest({"num_rules": len(rule_list), "source": "api"})
    scope = {
        "authorized_by": req.authorized_by,
        "environment": req.environment,
        "date_range": req.date_range,
        "notes": req.notes,
    }
    report = build_report(scenario_results, findings, scope, manifest)
    # ensure mapping present for all findings in response
    for f in report["firewall_findings"]:
        f.setdefault("compliance_clauses", map_finding(f["check"]))
    return report
