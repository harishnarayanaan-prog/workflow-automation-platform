"""Typer CLI for FlowForge: validate, run, serve, runs, and show."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer
import uvicorn

from flowforge.api import create_app
from flowforge.executor import WorkflowExecutor
from flowforge.loader import WorkflowValidationError, load_workflow_file
from flowforge.storage import NotFoundError, SQLiteStorage

app = typer.Typer(name="flowforge", help="FlowForge self-hosted workflow automation CLI.")


@app.command()
def validate(
    file: Path = typer.Argument(..., help="Path to YAML or JSON workflow file."),
) -> None:
    """Validate a workflow definition file."""
    try:
        wf = load_workflow_file(file)
    except WorkflowValidationError as exc:
        typer.secho(f"Validation failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(
        f"Valid workflow '{wf.id}' ({wf.name}): {len(wf.steps)} steps, trigger={wf.trigger.type}"
    )


@app.command()
def run(
    file: Path = typer.Argument(..., help="Path to YAML or JSON workflow file."),
    payload: str = typer.Option("{}", "--payload", help="JSON trigger payload object."),
    db: Path = typer.Option(Path("flowforge.db"), "--db", help="SQLite database path."),
    log_dir: Path = typer.Option(Path("runs"), "--log-dir", help="Directory for log steps."),
) -> None:
    """Validate and execute a workflow file locally."""
    try:
        wf = load_workflow_file(file)
    except WorkflowValidationError as exc:
        typer.secho(f"Validation failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    try:
        parsed_payload: Any = json.loads(payload)
    except json.JSONDecodeError as exc:
        typer.secho(f"Invalid JSON payload: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    if not isinstance(parsed_payload, dict):
        typer.secho("Payload must be a JSON object.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    storage = SQLiteStorage(db)
    try:
        storage.upsert_workflow(wf)
        executor = WorkflowExecutor(log_dir=log_dir)
        record = executor.execute(
            wf, trigger_type="manual", trigger_payload=parsed_payload
        )
        storage.save_run(record)
        typer.echo(record.model_dump_json(indent=2))
        if record.status != "succeeded":
            raise typer.Exit(code=1)
    finally:
        storage.close()


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host."),
    port: int = typer.Option(8000, "--port", help="Bind port."),
    db: Path = typer.Option(Path("flowforge.db"), "--db", help="SQLite database path."),
) -> None:
    """Start the FlowForge FastAPI server."""
    storage = SQLiteStorage(db)
    fastapi_app = create_app(storage=storage)
    uvicorn.run(fastapi_app, host=host, port=port)


@app.command()
def runs(
    db: Path = typer.Option(Path("flowforge.db"), "--db", help="SQLite database path."),
    workflow_id: str | None = typer.Option(None, "--workflow-id", help="Filter by workflow ID."),
    limit: int = typer.Option(20, "--limit", help="Maximum runs to list."),
) -> None:
    """List recorded workflow runs from SQLite."""
    storage = SQLiteStorage(db)
    try:
        records = storage.list_runs(workflow_id=workflow_id, limit=limit)
        summary = [
            {
                "run_id": r.run_id,
                "workflow_id": r.workflow_id,
                "trigger_type": r.trigger_type,
                "status": r.status,
                "duration_ms": r.duration_ms,
            }
            for r in records
        ]
        typer.echo(json.dumps(summary, indent=2))
    finally:
        storage.close()


@app.command()
def show(
    run_id: str = typer.Argument(..., help="Run ID to inspect."),
    db: Path = typer.Option(Path("flowforge.db"), "--db", help="SQLite database path."),
) -> None:
    """Show full details for a single run."""
    storage = SQLiteStorage(db)
    try:
        record = storage.get_run(run_id)
        typer.echo(record.model_dump_json(indent=2))
    except NotFoundError as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
    finally:
        storage.close()
