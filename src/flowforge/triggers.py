"""Webhook security verification and deterministic schedule trigger manager."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from collections.abc import Callable
from typing import Any

from flowforge.models import RunRecord, WorkflowDefinition


class WebhookAuthError(PermissionError):
    """Raised on missing, invalid, stale, or replayed webhook signatures."""


class PayloadTooLargeError(ValueError):
    """Raised when a webhook payload exceeds max_payload_bytes."""


class WebhookPayloadError(ValueError):
    """Raised when a webhook body is not valid JSON object."""


class WebhookVerifier:
    """Verifies HMAC-SHA256 webhook signatures with replay-window and size checks."""

    def __init__(
        self,
        secret: str,
        *,
        replay_window_seconds: float = 300.0,
        max_payload_bytes: int = 1_048_576,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.secret = secret
        self.replay_window_seconds = replay_window_seconds
        self.max_payload_bytes = max_payload_bytes
        self.clock = clock
        self._lock = threading.Lock()
        self._seen: dict[tuple[str, str], float] = {}

    @staticmethod
    def sign(secret: str, timestamp: str, raw_body: bytes) -> str:
        """Create a `sha256=<hex>` signature for testing and client callers."""
        message = f"{timestamp}.".encode() + raw_body
        digest = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
        return f"sha256={digest}"

    def verify(
        self,
        raw_body: bytes,
        signature_header: str | None,
        timestamp_header: str | None,
    ) -> dict[str, Any]:
        """Verify size, timestamp freshness, HMAC-SHA256 signature, replay, and JSON."""
        if len(raw_body) > self.max_payload_bytes:
            raise PayloadTooLargeError(
                f"Payload size {len(raw_body)} bytes exceeds limit {self.max_payload_bytes}"
            )

        if not signature_header or not timestamp_header:
            raise WebhookAuthError("Missing webhook signature or timestamp header")

        try:
            ts = float(timestamp_header)
        except ValueError as exc:
            raise WebhookAuthError("Invalid webhook timestamp header") from exc

        now = self.clock()
        if abs(now - ts) > self.replay_window_seconds:
            raise WebhookAuthError("Stale webhook timestamp outside replay window")

        provided = signature_header.strip()
        if provided.startswith("sha256="):
            provided = provided[len("sha256=") :]

        expected = hmac.new(
            self.secret.encode("utf-8"),
            f"{timestamp_header}.".encode() + raw_body,
            hashlib.sha256,
        ).hexdigest()

        if not hmac.compare_digest(provided.lower(), expected.lower()):
            raise WebhookAuthError("Invalid webhook signature")

        cache_key = (timestamp_header, provided.lower())
        with self._lock:
            expired = [
                k for k, seen_at in self._seen.items()
                if (now - seen_at) > self.replay_window_seconds
            ]
            for k in expired:
                del self._seen[k]

            if cache_key in self._seen:
                raise WebhookAuthError("Replayed webhook timestamp/signature")
            self._seen[cache_key] = now

        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WebhookPayloadError(f"Malformed JSON payload: {exc}") from exc

        if not isinstance(parsed, dict):
            raise WebhookPayloadError("Webhook JSON payload must be an object")

        return parsed


class ScheduleManager:
    """Testable interval scheduler using an injected clock."""

    def __init__(self, *, clock: Callable[[], float] = time.time) -> None:
        self.clock = clock
        self._last_run: dict[str, float] = {}

    def tick(
        self,
        workflows: list[WorkflowDefinition],
        runner: Callable[[WorkflowDefinition], RunRecord],
    ) -> list[RunRecord]:
        """Evaluate all schedule-triggered workflows and run any that are due."""
        now = self.clock()
        triggered: list[RunRecord] = []
        for wf in workflows:
            if wf.trigger.type != "schedule" or wf.trigger.interval_seconds is None:
                continue
            last = self._last_run.get(wf.id)
            if last is None or (now - last) >= wf.trigger.interval_seconds:
                record = runner(wf)
                self._last_run[wf.id] = now
                triggered.append(record)
        return triggered
