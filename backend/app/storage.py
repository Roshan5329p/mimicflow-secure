"""SQLite persistence for workflows, scoped runs, and security audit logs."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from app import config
from app.schemas import RunResult, SecurityAuditEvent, WorkflowRecord

FORBIDDEN_LOG_KEYS = {"gemini_api_key", "api_key", "password", "token", "secret", "students", "raw_csv", "email_drafts"}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db_path() -> Path:
    return config.settings.database_path


def _connect() -> sqlite3.Connection:
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS workflows (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                plan_hash TEXT NOT NULL,
                approved_plan_hash TEXT,
                approved_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                workflow_id TEXT NOT NULL,
                plan_hash TEXT NOT NULL,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                status TEXT NOT NULL,
                action TEXT NOT NULL,
                reason TEXT NOT NULL,
                workflow_id TEXT,
                run_id TEXT,
                details_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _scrub_details(details: Optional[dict[str, Any]]) -> dict[str, Any]:
    if not details:
        return {}
    safe: dict[str, Any] = {}
    for k, v in details.items():
        if k.lower() in FORBIDDEN_LOG_KEYS:
            safe[k] = "[REDACTED]"
        elif isinstance(v, str) and len(v) > 240:
            safe[k] = v[:240] + "..."
        else:
            safe[k] = v
    return safe


def log_audit_event(
    event_type: str,
    status: str,
    action: str,
    reason: str,
    workflow_id: Optional[str] = None,
    run_id: Optional[str] = None,
    details: Optional[dict[str, Any]] = None,
) -> SecurityAuditEvent:
    init_db()
    ts = utc_now_iso()
    safe_details = _scrub_details(details)
    with _connect() as conn:
        cursor = conn.execute(
            """
            INSERT INTO audit_logs (timestamp, event_type, status, action, reason, workflow_id, run_id, details_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, event_type, status, action, reason[:500], workflow_id, run_id, json.dumps(safe_details)),
        )
        conn.commit()
        event_id = int(cursor.lastrowid)
    return SecurityAuditEvent(
        id=event_id,
        timestamp=ts,
        event_type=event_type,
        status=status,  # type: ignore[arg-type]
        action=action,
        reason=reason[:500],
        workflow_id=workflow_id,
        run_id=run_id,
        details=safe_details,
    )


def save_workflow(workflow: WorkflowRecord) -> WorkflowRecord:
    init_db()
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO workflows (
                id, name, source, status, payload_json, plan_hash, approved_plan_hash,
                approved_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                source = excluded.source,
                status = excluded.status,
                payload_json = excluded.payload_json,
                plan_hash = excluded.plan_hash,
                approved_plan_hash = excluded.approved_plan_hash,
                approved_at = excluded.approved_at,
                updated_at = excluded.updated_at
            """,
            (
                workflow.id,
                workflow.name,
                workflow.source,
                workflow.status,
                workflow.model_dump_json(),
                workflow.plan_hash,
                workflow.approved_plan_hash,
                workflow.approved_at,
                workflow.created_at,
                workflow.updated_at,
            ),
        )
        conn.commit()
    return workflow


def list_workflows() -> list[WorkflowRecord]:
    init_db()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT payload_json FROM workflows ORDER BY updated_at DESC"
        ).fetchall()
    return [WorkflowRecord.model_validate_json(row["payload_json"]) for row in rows]


def get_workflow(workflow_id: str) -> Optional[WorkflowRecord]:
    init_db()
    with _connect() as conn:
        row = conn.execute(
            "SELECT payload_json FROM workflows WHERE id = ?",
            (workflow_id,),
        ).fetchone()
    if not row:
        return None
    return WorkflowRecord.model_validate_json(row["payload_json"])


def save_run(result: RunResult) -> RunResult:
    init_db()
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO runs (run_id, workflow_id, plan_hash, result_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                result.run_id,
                result.workflow_id,
                result.plan_hash,
                result.model_dump_json(),
                result.created_at,
            ),
        )
        conn.commit()
    return result


def get_run(run_id: str) -> Optional[RunResult]:
    init_db()
    with _connect() as conn:
        row = conn.execute(
            "SELECT result_json FROM runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
    if not row:
        return None
    return RunResult.model_validate_json(row["result_json"])


def list_audit_events(status_filter: Optional[str] = None, limit: int = 150) -> list[SecurityAuditEvent]:
    init_db()
    safe_limit = max(1, min(limit, 500))
    with _connect() as conn:
        if status_filter and status_filter.upper() in {"APPROVED", "REJECTED", "BLOCKED", "INFO"}:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE status = ? ORDER BY id DESC LIMIT ?",
                (status_filter.upper(), safe_limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
    return [
        SecurityAuditEvent(
            id=int(row["id"]),
            timestamp=row["timestamp"],
            event_type=row["event_type"],
            status=row["status"],
            action=row["action"],
            reason=row["reason"],
            workflow_id=row["workflow_id"],
            run_id=row["run_id"],
            details=json.loads(row["details_json"] or "{}"),
        )
        for row in rows
    ]


def get_audit_counts() -> dict[str, int]:
    init_db()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM audit_logs GROUP BY status"
        ).fetchall()
    counts = {"APPROVED": 0, "REJECTED": 0, "BLOCKED": 0, "INFO": 0}
    for row in rows:
        counts[row["status"]] = int(row["cnt"])
    return counts
