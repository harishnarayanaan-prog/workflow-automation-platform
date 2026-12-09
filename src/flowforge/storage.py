"""Thread-safe SQLite persistence for workflows, runs, and idempotency keys."""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

from flowforge.models import RunRecord, WorkflowDefinition


class WorkflowConflictError(ValueError):
    """Raised when creating a workflow with an ID that already exists."""


class NotFoundError(KeyError):
    """Raised when a workflow or run ID does not exist."""


class SQLiteStorage:
    """SQLite-backed store with RLock protection for concurrent access."""

    def __init__(self, db_path: Path | str = "flowforge.db") -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS workflows (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    definition_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    workflow_id TEXT NOT NULL,
                    trigger_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at REAL NOT NULL,
                    record_json TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    workflow_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (workflow_id, idempotency_key)
                )
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def create_workflow(self, workflow: WorkflowDefinition) -> WorkflowDefinition:
        with self._lock:
            try:
                with self._conn:
                    self._conn.execute(
                        "INSERT INTO workflows (id, name, definition_json, created_at) "
                        "VALUES (?, ?, ?, ?)",
                        (workflow.id, workflow.name, workflow.model_dump_json(), time.time()),
                    )
            except sqlite3.IntegrityError as exc:
                raise WorkflowConflictError(
                    f"Workflow '{workflow.id}' already exists"
                ) from exc
        return workflow

    def upsert_workflow(self, workflow: WorkflowDefinition) -> WorkflowDefinition:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO workflows (id, name, definition_json, created_at) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET name=excluded.name, "
                "definition_json=excluded.definition_json",
                (workflow.id, workflow.name, workflow.model_dump_json(), time.time()),
            )
        return workflow

    def list_workflows(self) -> list[WorkflowDefinition]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT definition_json FROM workflows ORDER BY created_at DESC"
            ).fetchall()
        return [WorkflowDefinition.model_validate_json(r["definition_json"]) for r in rows]

    def get_workflow(self, workflow_id: str) -> WorkflowDefinition:
        with self._lock:
            row = self._conn.execute(
                "SELECT definition_json FROM workflows WHERE id = ?",
                (workflow_id,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"Workflow '{workflow_id}' not found")
        return WorkflowDefinition.model_validate_json(row["definition_json"])

    def delete_workflow(self, workflow_id: str) -> None:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM workflows WHERE id = ?",
                (workflow_id,),
            )
            if cur.rowcount == 0:
                raise NotFoundError(f"Workflow '{workflow_id}' not found")

    def save_run(self, record: RunRecord) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO runs "
                "(run_id, workflow_id, trigger_type, status, started_at, record_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    record.run_id,
                    record.workflow_id,
                    record.trigger_type,
                    record.status,
                    record.started_at,
                    record.model_dump_json(),
                ),
            )

    def list_runs(
        self, workflow_id: str | None = None, limit: int = 100
    ) -> list[RunRecord]:
        with self._lock:
            if workflow_id is not None:
                rows = self._conn.execute(
                    "SELECT record_json FROM runs WHERE workflow_id = ? "
                    "ORDER BY started_at DESC LIMIT ?",
                    (workflow_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT record_json FROM runs ORDER BY started_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [RunRecord.model_validate_json(r["record_json"]) for r in rows]

    def get_run(self, run_id: str) -> RunRecord:
        with self._lock:
            row = self._conn.execute(
                "SELECT record_json FROM runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"Run '{run_id}' not found")
        return RunRecord.model_validate_json(row["record_json"])

    def get_idempotent_run(self, workflow_id: str, key: str) -> RunRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT run_id FROM idempotency_keys "
                "WHERE workflow_id = ? AND idempotency_key = ?",
                (workflow_id, key),
            ).fetchone()
            if row is None:
                return None
            return self.get_run(row["run_id"])

    def save_idempotency_key(self, workflow_id: str, key: str, run_id: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO idempotency_keys "
                "(workflow_id, idempotency_key, run_id, created_at) VALUES (?, ?, ?, ?)",
                (workflow_id, key, run_id, time.time()),
            )
