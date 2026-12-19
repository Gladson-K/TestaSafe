from __future__ import annotations

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DB_PATH = Path(os.getenv("SV_DB_PATH", "/tmp/sentinelvault.db"))


def _conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init_db() -> None:
    with _conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS runs(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT, verdict TEXT, profile TEXT, authorized_by TEXT,
            environment TEXT, summary_json TEXT, manifest_json TEXT, report_json TEXT)"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS audit(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT, actor TEXT, action TEXT, detail_json TEXT)"""
        )


def audit(actor: str, action: str, detail: dict[str, Any]) -> None:
    try:
        with _conn() as c:
            c.execute(
                "INSERT INTO audit(ts,actor,action,detail_json) VALUES(?,?,?,?)",
                (datetime.now(UTC).isoformat(), actor or "unknown", action, json.dumps(detail)),
            )
    except Exception:
        return


def save_run(report: dict[str, Any], scope: dict[str, Any]) -> int:
    with _conn() as c:
        cur = c.execute(
            (
                "INSERT INTO runs(ts,verdict,profile,authorized_by,environment,"
                "summary_json,manifest_json,report_json) VALUES(?,?,?,?,?,?,?,?)"
            ),
            (
                datetime.now(UTC).isoformat(),
                report.get("verdict"),
                scope.get("profile", "all"),
                scope.get("authorized_by"),
                scope.get("environment"),
                json.dumps(report.get("summary")),
                json.dumps(report.get("manifest")),
                json.dumps(report),
            ),
        )
        return int(cur.lastrowid)


def list_runs(limit: int = 20) -> list[dict[str, Any]]:
    with _conn() as c:
        rows = c.execute(
            "SELECT id,ts,verdict,profile,authorized_by,environment,summary_json,manifest_json "
            "FROM runs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    out = []
    for r in rows:
        out.append(
            {
                "id": r["id"],
                "ts": r["ts"],
                "verdict": r["verdict"],
                "scope": {
                    "profile": r["profile"],
                    "authorized_by": r["authorized_by"],
                    "environment": r["environment"],
                },
                "summary": json.loads(r["summary_json"]),
                "manifest": json.loads(r["manifest_json"]),
            }
        )
    return out


def get_run(run_id: int) -> dict[str, Any] | None:
    with _conn() as c:
        r = c.execute("SELECT report_json FROM runs WHERE id=?", (run_id,)).fetchone()
    return json.loads(r["report_json"]) if r else None


def list_audit(limit: int = 50) -> list[dict[str, Any]]:
    with _conn() as c:
        rows = c.execute(
            "SELECT id,ts,actor,action,detail_json FROM audit ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "ts": r["ts"],
            "actor": r["actor"],
            "action": r["action"],
            "detail": json.loads(r["detail_json"]),
        }
        for r in rows
    ]
