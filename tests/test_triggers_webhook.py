"""Tests for webhook HMAC-SHA256 security, replay protection, and fake-clock scheduler."""

from __future__ import annotations

import pytest

from flowforge.executor import WorkflowExecutor
from flowforge.loader import validate_workflow_dict
from flowforge.triggers import (
    PayloadTooLargeError,
    ScheduleManager,
    WebhookAuthError,
    WebhookPayloadError,
    WebhookVerifier,
)


def test_webhook_valid_signature() -> None:
    now = 1_700_000_000.0
    secret = "webhook-secret-xyz"
    verifier = WebhookVerifier(secret, clock=lambda: now)
    body = b'{"event": "deploy", "env": "staging"}'
    ts = str(int(now))
    sig = WebhookVerifier.sign(secret, ts, body)

    parsed = verifier.verify(body, sig, ts)
    assert parsed == {"event": "deploy", "env": "staging"}


@pytest.mark.parametrize(
    ("case", "exc_type"),
    [
        pytest.param("wrong-signature", WebhookAuthError, id="wrong-signature"),
        pytest.param("missing-signature", WebhookAuthError, id="missing-signature"),
        pytest.param("stale-timestamp", WebhookAuthError, id="stale-timestamp"),
        pytest.param("oversized-payload", PayloadTooLargeError, id="oversized-payload"),
        pytest.param("malformed-json", WebhookPayloadError, id="malformed-json"),
    ],
)
def test_webhook_security_rejections(case: str, exc_type: type[Exception]) -> None:
    now = 1_700_000_000.0
    secret = "webhook-secret-xyz"
    verifier = WebhookVerifier(
        secret,
        replay_window_seconds=60.0,
        max_payload_bytes=64,
        clock=lambda: now,
    )
    body = b'{"ok": true}'
    ts = str(int(now))
    sig = WebhookVerifier.sign(secret, ts, body)

    if case == "wrong-signature":
        sig = "sha256=" + ("0" * 64)
    elif case == "missing-signature":
        sig = None
    elif case == "stale-timestamp":
        ts = str(int(now - 600))
        sig = WebhookVerifier.sign(secret, ts, body)
    elif case == "oversized-payload":
        body = b'{"data": "' + (b"a" * 100) + b'"}'
        sig = WebhookVerifier.sign(secret, ts, body)
    elif case == "malformed-json":
        body = b"{not-valid-json"
        sig = WebhookVerifier.sign(secret, ts, body)

    with pytest.raises(exc_type):
        verifier.verify(body, sig, ts)


def test_webhook_replayed_timestamp_rejected() -> None:
    now = 1_700_000_000.0
    secret = "webhook-secret-xyz"
    verifier = WebhookVerifier(secret, clock=lambda: now)
    body = b'{"ok": true}'
    ts = str(int(now))
    sig = WebhookVerifier.sign(secret, ts, body)

    assert verifier.verify(body, sig, ts) == {"ok": True}
    with pytest.raises(WebhookAuthError, match="Replayed"):
        verifier.verify(body, sig, ts)


def test_scheduler_with_fake_clock(tmp_path) -> None:
    now = {"t": 100.0}
    scheduler = ScheduleManager(clock=lambda: now["t"])
    executor = WorkflowExecutor(clock=lambda: now["t"], log_dir=tmp_path)
    wf = validate_workflow_dict(
        {
            "id": "sched-1",
            "name": "Periodic Check",
            "trigger": {"type": "schedule", "interval_seconds": 30},
            "steps": [{"id": "s1", "type": "transform", "params": {"template": "tick"}}],
        }
    )

    first = scheduler.tick([wf], lambda w: executor.execute(w, trigger_type="schedule"))
    assert len(first) == 1

    now["t"] = 120.0
    second = scheduler.tick([wf], lambda w: executor.execute(w, trigger_type="schedule"))
    assert len(second) == 0

    now["t"] = 130.0
    third = scheduler.tick([wf], lambda w: executor.execute(w, trigger_type="schedule"))
    assert len(third) == 1
