"""Tests for SQLiteStorage persistence, conflicts, and concurrent access."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from flowforge.executor import WorkflowExecutor
from flowforge.loader import validate_workflow_dict
from flowforge.storage import NotFoundError, SQLiteStorage, WorkflowConflictError


def test_sqlite_persist_and_reload(tmp_path: Path) -> None:
    db_file = tmp_path / "test.db"
    wf = validate_workflow_dict(
        {
            "id": "wf-store",
            "name": "Stored Workflow",
            "steps": [{"id": "s1", "type": "transform", "params": {"template": "ok"}}],
        }
    )

    store1 = SQLiteStorage(db_file)
    store1.create_workflow(wf)
    run = WorkflowExecutor(log_dir=tmp_path).execute(wf)
    store1.save_run(run)
    store1.close()

    store2 = SQLiteStorage(db_file)
    loaded_wf = store2.get_workflow("wf-store")
    loaded_run = store2.get_run(run.run_id)
    assert loaded_wf.name == "Stored Workflow"
    assert loaded_run.run_id == run.run_id
    assert len(store2.list_workflows()) == 1
    assert len(store2.list_runs(workflow_id="wf-store")) == 1
    store2.close()


def test_storage_conflicts_and_not_found(tmp_path: Path) -> None:
    store = SQLiteStorage(tmp_path / "test.db")
    wf = validate_workflow_dict(
        {
            "id": "wf-dup",
            "name": "Dup",
            "steps": [{"id": "s1", "type": "transform"}],
        }
    )
    store.create_workflow(wf)
    with pytest.raises(WorkflowConflictError):
        store.create_workflow(wf)

    with pytest.raises(NotFoundError):
        store.get_workflow("missing")
    with pytest.raises(NotFoundError):
        store.delete_workflow("missing")
    with pytest.raises(NotFoundError):
        store.get_run("missing")

    store.delete_workflow("wf-dup")
    assert store.list_workflows() == []
    store.close()


def test_storage_concurrent_run_saves(tmp_path: Path) -> None:
    store = SQLiteStorage(tmp_path / "concurrent.db")
    wf = validate_workflow_dict(
        {
            "id": "wf-conc",
            "name": "Concurrent",
            "steps": [{"id": "s1", "type": "transform", "params": {"template": "ok"}}],
        }
    )
    store.create_workflow(wf)
    executor = WorkflowExecutor(log_dir=tmp_path)

    def _run_and_save(i: int) -> str:
        rec = executor.execute(wf, trigger_payload={"i": i})
        store.save_run(rec)
        return rec.run_id

    with ThreadPoolExecutor(max_workers=4) as pool:
        run_ids = list(pool.map(_run_and_save, range(8)))

    assert len(set(run_ids)) == 8
    assert len(store.list_runs(workflow_id="wf-conc")) == 8
    store.close()
