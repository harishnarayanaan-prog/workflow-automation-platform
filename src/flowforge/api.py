"""FastAPI application exposing workflows, runs, and authenticated webhooks."""

from __future__ import annotations

import os
import threading
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from flowforge import __version__
from flowforge.executor import WorkflowExecutor
from flowforge.loader import WorkflowValidationError, validate_workflow_dict
from flowforge.models import RunRecord, WorkflowDefinition
from flowforge.storage import NotFoundError, SQLiteStorage, WorkflowConflictError
from flowforge.triggers import (
    PayloadTooLargeError,
    WebhookAuthError,
    WebhookPayloadError,
    WebhookVerifier,
)


class ManualRunRequest(BaseModel):
    """Optional payload for manual workflow execution."""

    payload: dict[str, Any] = Field(default_factory=dict)


class HealthResponse(BaseModel):
    """Health check response."""

    status: str
    version: str


class DeleteResponse(BaseModel):
    """Workflow deletion response."""

    deleted: bool
    id: str


def create_app(
    *,
    storage: SQLiteStorage | None = None,
    executor: WorkflowExecutor | None = None,
    webhook_verifier: WebhookVerifier | None = None,
    cors_origins: list[str] | None = None,
) -> FastAPI:
    """Create and configure the FlowForge FastAPI application."""
    db_path = os.environ.get("FLOWFORGE_DB_PATH", "flowforge.db")
    store = storage or SQLiteStorage(db_path)
    runner = executor or WorkflowExecutor()
    webhook_secret = os.environ.get("FLOWFORGE_WEBHOOK_SECRET", "flowforge-dev-secret")
    verifier = webhook_verifier or WebhookVerifier(webhook_secret)
    idempotency_lock = threading.Lock()

    app = FastAPI(title="FlowForge API", version=__version__)
    allowed_origins = cors_origins or [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    @app.get("/api/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(status="ok", version=__version__)

    @app.get("/api/workflows", response_model=list[WorkflowDefinition])
    def list_workflows() -> list[WorkflowDefinition]:
        return store.list_workflows()

    @app.post(
        "/api/workflows",
        response_model=WorkflowDefinition,
        status_code=status.HTTP_201_CREATED,
    )
    def create_workflow(body: dict[str, Any]) -> WorkflowDefinition:
        try:
            wf = validate_workflow_dict(body)
        except WorkflowValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

        try:
            return store.create_workflow(wf)
        except WorkflowConflictError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc

    @app.get("/api/workflows/{workflow_id}", response_model=WorkflowDefinition)
    def get_workflow(workflow_id: str) -> WorkflowDefinition:
        try:
            return store.get_workflow(workflow_id)
        except NotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

    @app.delete("/api/workflows/{workflow_id}", response_model=DeleteResponse)
    def delete_workflow(workflow_id: str) -> DeleteResponse:
        try:
            store.delete_workflow(workflow_id)
        except NotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
        return DeleteResponse(deleted=True, id=workflow_id)

    @app.post("/api/workflows/{workflow_id}/run", response_model=RunRecord)
    def run_workflow(
        workflow_id: str,
        body: ManualRunRequest | None = None,
    ) -> RunRecord:
        try:
            wf = store.get_workflow(workflow_id)
        except NotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

        payload = body.payload if body is not None else {}
        record = runner.execute(wf, trigger_type="manual", trigger_payload=payload)
        store.save_run(record)
        return record

    @app.post("/api/webhooks/{workflow_id}", response_model=RunRecord)
    async def trigger_webhook(
        workflow_id: str,
        request: Request,
        x_flowforge_signature: str | None = Header(default=None),
        x_flowforge_timestamp: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None),
    ) -> RunRecord:
        try:
            wf = store.get_workflow(workflow_id)
        except NotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

        raw_body = await request.body()
        try:
            payload = verifier.verify(
                raw_body,
                x_flowforge_signature,
                x_flowforge_timestamp,
            )
        except PayloadTooLargeError as exc:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=str(exc),
            ) from exc
        except WebhookAuthError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
            ) from exc
        except WebhookPayloadError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

        if idempotency_key:
            with idempotency_lock:
                existing = store.get_idempotent_run(workflow_id, idempotency_key)
                if existing is not None:
                    return existing
                record = runner.execute(
                    wf, trigger_type="webhook", trigger_payload=payload
                )
                store.save_run(record)
                store.save_idempotency_key(workflow_id, idempotency_key, record.run_id)
                return record

        record = runner.execute(wf, trigger_type="webhook", trigger_payload=payload)
        store.save_run(record)
        return record

    @app.get("/api/runs", response_model=list[RunRecord])
    def list_runs(workflow_id: str | None = None, limit: int = 100) -> list[RunRecord]:
        return store.list_runs(workflow_id=workflow_id, limit=limit)

    @app.get("/api/runs/{run_id}", response_model=RunRecord)
    def get_run(run_id: str) -> RunRecord:
        try:
            return store.get_run(run_id)
        except NotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

    return app
