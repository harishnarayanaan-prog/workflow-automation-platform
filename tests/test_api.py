"""Tests for FastAPI endpoints, status codes, webhook idempotency, and secret redaction."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from flowforge.api import create_app
from flowforge.executor import WorkflowExecutor
from flowforge.storage import SQLiteStorage
from flowforge.triggers import WebhookVerifier


def _make_client(
    tmp_path: Path,
    *,
    env: dict[str, str] | None = None,
    webhook_secret: str = "test-webhook-secret",
    max_payload_bytes: int = 1_048_576,
    now: float = 1_700_000_000.0,
) -> tuple[TestClient, SQLiteStorage, str]:
    store = SQLiteStorage(tmp_path / "api.db")
    executor = WorkflowExecutor(env=env or {}, log_dir=tmp_path / "runs")
    verifier = WebhookVerifier(
        webhook_secret,
        max_payload_bytes=max_payload_bytes,
        clock=lambda: now,
    )
    app = create_app(storage=store, executor=executor, webhook_verifier=verifier)
    return TestClient(app), store, webhook_secret


def test_health_and_workflow_crud_endpoints(tmp_path: Path) -> None:
    client, store, _ = _make_client(tmp_path)
    try:
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"

        wf_body = {
            "id": "wf-api",
            "name": "API Workflow",
            "steps": [{"id": "s1", "type": "transform", "params": {"template": "hi"}}],
        }
        r = client.post("/api/workflows", json=wf_body)
        assert r.status_code == 201
        assert r.json()["id"] == "wf-api"

        # Conflict 409
        r = client.post("/api/workflows", json=wf_body)
        assert r.status_code == 409

        # Invalid workflow 422
        r = client.post("/api/workflows", json={"id": "bad", "name": "Bad", "steps": []})
        assert r.status_code == 422

        # List & Get
        assert len(client.get("/api/workflows").json()) == 1
        assert client.get("/api/workflows/wf-api").status_code == 200
        assert client.get("/api/workflows/unknown").status_code == 404

        # Manual run + runs list/detail
        run_resp = client.post("/api/workflows/wf-api/run", json={"payload": {"x": 1}})
        assert run_resp.status_code == 200
        run_id = run_resp.json()["run_id"]
        assert client.post("/api/workflows/unknown/run", json={}).status_code == 404

        assert len(client.get("/api/runs").json()) == 1
        assert client.get(f"/api/runs/{run_id}").status_code == 200
        assert client.get("/api/runs/missing").status_code == 404

        # Delete
        assert client.delete("/api/workflows/wf-api").status_code == 200
        assert client.delete("/api/workflows/wf-api").status_code == 404
    finally:
        store.close()


def test_webhook_endpoint_security_and_idempotency(tmp_path: Path) -> None:
    now = 1_700_000_000.0
    client, store, secret = _make_client(tmp_path, max_payload_bytes=256, now=now)
    try:
        client.post(
            "/api/workflows",
            json={
                "id": "wf-hook",
                "name": "Webhook Flow",
                "trigger": {"type": "webhook"},
                "steps": [
                    {
                        "id": "echo",
                        "type": "transform",
                        "params": {"template": "{{ trigger.payload.event }}"},
                    }
                ],
            },
        )

        body = json.dumps({"event": "order.created"}).encode("utf-8")
        ts = str(int(now))
        sig = WebhookVerifier.sign(secret, ts, body)

        # Unknown workflow -> 404
        r_404 = client.post(
            "/api/webhooks/nope",
            content=body,
            headers={"X-FlowForge-Signature": sig, "X-FlowForge-Timestamp": ts},
        )
        assert r_404.status_code == 404

        # Bad signature -> 401
        r_401 = client.post(
            "/api/webhooks/wf-hook",
            content=body,
            headers={"X-FlowForge-Signature": "sha256=bad", "X-FlowForge-Timestamp": ts},
        )
        assert r_401.status_code == 401

        # Malformed JSON -> 422
        bad_json = b"{invalid"
        bad_sig = WebhookVerifier.sign(secret, ts, bad_json)
        r_422 = client.post(
            "/api/webhooks/wf-hook",
            content=bad_json,
            headers={"X-FlowForge-Signature": bad_sig, "X-FlowForge-Timestamp": ts},
        )
        assert r_422.status_code == 422

        # Valid webhook with Idempotency-Key
        ts1 = str(int(now + 1))
        sig1 = WebhookVerifier.sign(secret, ts1, body)
        r1 = client.post(
            "/api/webhooks/wf-hook",
            content=body,
            headers={
                "X-FlowForge-Signature": sig1,
                "X-FlowForge-Timestamp": ts1,
                "Idempotency-Key": "idem-key-1",
            },
        )
        assert r1.status_code == 200
        run_id_1 = r1.json()["run_id"]

        # Second call with same Idempotency-Key (and fresh signature) returns same run
        ts2 = str(int(now + 2))
        sig2 = WebhookVerifier.sign(secret, ts2, body)
        r2 = client.post(
            "/api/webhooks/wf-hook",
            content=body,
            headers={
                "X-FlowForge-Signature": sig2,
                "X-FlowForge-Timestamp": ts2,
                "Idempotency-Key": "idem-key-1",
            },
        )
        assert r2.status_code == 200
        assert r2.json()["run_id"] == run_id_1
        assert len(client.get("/api/runs?workflow_id=wf-hook").json()) == 1
    finally:
        store.close()


def test_secrets_never_appear_in_api_responses(tmp_path: Path) -> None:
    secret_val = "api-secret-do-not-leak-777"
    client, store, _ = _make_client(tmp_path, env={"API_TOKEN": secret_val})
    try:
        client.post(
            "/api/workflows",
            json={
                "id": "wf-sec",
                "name": "Secret API",
                "steps": [
                    {
                        "id": "s1",
                        "type": "transform",
                        "params": {"template": "auth={{ secrets.API_TOKEN }}"},
                    }
                ],
            },
        )
        run_resp = client.post("/api/workflows/wf-sec/run", json={})
        assert run_resp.status_code == 200
        assert secret_val not in run_resp.text
        assert "***REDACTED***" in run_resp.text

        runs_resp = client.get("/api/runs")
        assert secret_val not in runs_resp.text
    finally:
        store.close()


def test_concurrent_api_runs(tmp_path: Path) -> None:
    store = SQLiteStorage(tmp_path / "api_conc.db")
    executor = WorkflowExecutor(log_dir=tmp_path / "runs_conc")
    app = create_app(storage=store, executor=executor)

    async def _run_concurrent() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            create_resp = await ac.post(
                "/api/workflows",
                json={
                    "id": "wf-par-api",
                    "name": "Concurrent API",
                    "steps": [
                        {
                            "id": "s1",
                            "type": "transform",
                            "params": {"template": "{{ trigger.payload.n }}"},
                        }
                    ],
                },
            )
            assert create_resp.status_code == 201

            responses = await asyncio.gather(
                *[
                    ac.post("/api/workflows/wf-par-api/run", json={"payload": {"n": i}})
                    for i in range(6)
                ]
            )
            assert all(r.status_code == 200 for r in responses)
            runs_resp = await ac.get("/api/runs?workflow_id=wf-par-api")
            assert len(runs_resp.json()) == 6

    try:
        asyncio.run(_run_concurrent())
    finally:
        store.close()
