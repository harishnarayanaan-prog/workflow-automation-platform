"""Tests covering all three example workflows in examples/."""

from __future__ import annotations

import socket
from pathlib import Path

import httpx

from flowforge.executor import WorkflowExecutor
from flowforge.loader import load_workflow_file

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def test_example_webhook_alert(tmp_path: Path) -> None:
    wf = load_workflow_file(EXAMPLES_DIR / "webhook_alert.yaml")
    executor = WorkflowExecutor(log_dir=tmp_path)

    crit_run = executor.execute(
        wf,
        trigger_type="webhook",
        trigger_payload={"service": "payments", "severity": "critical"},
    )
    assert crit_run.status == "succeeded"
    assert crit_run.steps["page_oncall"].status == "succeeded"
    assert crit_run.steps["record_info"].status == "skipped"

    info_run = executor.execute(
        wf,
        trigger_type="webhook",
        trigger_payload={"service": "payments", "severity": "info"},
    )
    assert info_run.status == "succeeded"
    assert info_run.steps["page_oncall"].status == "skipped"
    assert info_run.steps["record_info"].status == "succeeded"


def test_example_scheduled_healthcheck(tmp_path: Path) -> None:
    wf = load_workflow_file(EXAMPLES_DIR / "scheduled_healthcheck.yaml")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"healthy": True})

    def fake_dns(host: str, port: int) -> list[tuple]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    executor = WorkflowExecutor(
        http_transport=httpx.MockTransport(handler),
        dns_resolver=fake_dns,
        log_dir=tmp_path,
    )
    run = executor.execute(wf, trigger_type="schedule")
    assert run.status == "succeeded"
    assert run.steps["ping"].output["status_code"] == 200
    assert run.steps["log_healthy"].status == "succeeded"


def test_example_llm_summary(tmp_path: Path) -> None:
    wf = load_workflow_file(EXAMPLES_DIR / "llm_summary.yaml")
    executor = WorkflowExecutor(log_dir=tmp_path)
    run = executor.execute(
        wf,
        trigger_type="manual",
        trigger_payload={
            "title": "DB Latency Spike",
            "details": "p99 query latency rose to 450ms for 4 minutes",
        },
    )
    assert run.status == "succeeded"
    assert run.steps["summarize"].output["provider"] == "mock, no LLM"
    assert "DB Latency Spike" in run.steps["save_summary"].output["entry"]["message"]
