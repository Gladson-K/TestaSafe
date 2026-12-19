from __future__ import annotations

from pydantic import BaseModel, Field


class ScopeStatement(BaseModel):
    """F10: user-filled authorization/scope block, embedded verbatim in every report."""

    authorized_by: str = "UNFILLED — name/title of person who authorized this test run"
    environment: str = "UNFILLED — e.g. 'bundled mock target (no production systems involved)'"
    date_range: str = "UNFILLED — e.g. 'one-off run, 2026-12-19'"
    notes: str = ""


class RunConfig(BaseModel):
    scope: ScopeStatement = Field(default_factory=ScopeStatement)
    failed_login_threshold: int = 5
    mass_file_access_threshold: int = 20
    cde_zone: str = "cde"
    out_dir: str = "sentinelvault_out"
