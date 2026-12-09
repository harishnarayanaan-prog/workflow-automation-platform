"""Workflow DAG executor with retries, backoff, timeouts, branching, and redaction."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from pathlib import Path
from typing import Any

import httpx

from flowforge.http_client import ResolverFn, safe_http_request
from flowforge.llm import LLMProvider, get_llm_provider
from flowforge.loader import topological_levels
from flowforge.models import (
    RunRecord,
    StepDefinition,
    StepResult,
    TriggerType,
    WorkflowDefinition,
)
from flowforge.templating import build_secrets_map, redact_secrets, resolve_value

ClockFn = Callable[[], float]
SleeperFn = Callable[[float], None]


class StepExecutionError(RuntimeError):
    """Raised when a step fails during execution."""


def _evaluate_condition(left: Any, op: str, right: Any = None) -> bool:
    """Evaluate a safe, non-eval condition operation."""
    ops: dict[str, Callable[[Any, Any], bool]] = {
        "==": lambda a, b: a == b,
        "!=": lambda a, b: a != b,
        ">": lambda a, b: a > b,
        ">=": lambda a, b: a >= b,
        "<": lambda a, b: a < b,
        "<=": lambda a, b: a <= b,
        "contains": lambda a, b: (
            str(b) in str(a) if not isinstance(a, (list, dict, set)) else b in a
        ),
        "truthy": lambda a, _: bool(a),
        "falsy": lambda a, _: not bool(a),
    }
    if op not in ops:
        raise StepExecutionError(f"Unsupported condition operator: '{op}'")
    return bool(ops[op](left, right))


def _evaluate_when(when_expr: str, context: Mapping[str, Any], secret_tracker: set[str]) -> bool:
    """Evaluate a step's `when` guard such as `steps.check.output.matched == true`."""
    expr = when_expr.strip()
    for op in ("==", "!="):
        if op in expr:
            lhs_raw, rhs_raw = [part.strip() for part in expr.split(op, 1)]
            lhs_tpl = lhs_raw if lhs_raw.startswith("{{") else f"{{{{ {lhs_raw} }}}}"
            lhs_val = resolve_value(lhs_tpl, context, secret_tracker)
            if rhs_raw.lower() == "true":
                rhs_val: Any = True
            elif rhs_raw.lower() == "false":
                rhs_val = False
            elif rhs_raw.isdigit():
                rhs_val = int(rhs_raw)
            else:
                rhs_val = rhs_raw.strip("'\"")
            return _evaluate_condition(lhs_val, op, rhs_val)

    tpl = expr if expr.startswith("{{") else f"{{{{ {expr} }}}}"
    return bool(resolve_value(tpl, context, secret_tracker))


class WorkflowExecutor:
    """Executes validated workflows deterministically and safely."""

    def __init__(
        self,
        *,
        clock: ClockFn = time.monotonic,
        sleeper: SleeperFn = time.sleep,
        http_transport: httpx.BaseTransport | None = None,
        dns_resolver: ResolverFn | None = None,
        llm_provider: LLMProvider | None = None,
        env: Mapping[str, str] | None = None,
        log_dir: Path | None = None,
    ) -> None:
        self.clock = clock
        self.sleeper = sleeper
        self.http_transport = http_transport
        self.dns_resolver = dns_resolver
        self.env = env
        self.llm_provider = llm_provider or get_llm_provider(env)
        self.log_dir = log_dir or Path("runs")

    def _run_step_once(
        self,
        step: StepDefinition,
        resolved_params: dict[str, Any],
        run_id: str,
        secret_tracker: set[str],
    ) -> Any:
        stype = step.type

        if stype == "transform":
            if "template" in resolved_params:
                return {"result": resolved_params["template"]}
            return resolved_params

        if stype == "condition":
            left = resolved_params.get("left")
            op = str(resolved_params.get("op", "truthy"))
            right = resolved_params.get("right")
            matched = _evaluate_condition(left, op, right)
            return {"matched": matched, "branch": "true" if matched else "false"}

        if stype == "delay":
            seconds = float(resolved_params.get("seconds", 0.0))
            if seconds < 0:
                raise StepExecutionError("delay seconds must be >= 0")
            if seconds > step.timeout_seconds:
                raise TimeoutError(
                    f"Delay {seconds}s exceeds step timeout {step.timeout_seconds}s"
                )
            self.sleeper(seconds)
            return {"slept_seconds": seconds}

        if stype == "http_request":
            return safe_http_request(
                method=str(resolved_params.get("method", "GET")),
                url=str(resolved_params["url"]),
                headers=resolved_params.get("headers"),
                json_body=resolved_params.get("json"),
                timeout_seconds=min(
                    float(resolved_params.get("timeout_seconds", step.timeout_seconds)),
                    step.timeout_seconds,
                ),
                max_bytes=int(resolved_params.get("max_bytes", 1_048_576)),
                allowed_domains=resolved_params.get("allowed_domains"),
                transport=self.http_transport,
                resolver=self.dns_resolver,
            )

        if stype == "llm":
            prompt = str(resolved_params.get("prompt", ""))
            system = str(resolved_params.get("system", ""))
            max_tokens = int(resolved_params.get("max_tokens", 256))
            return self.llm_provider.generate(
                prompt=prompt, system=system, max_tokens=max_tokens
            )

        if stype in {"log", "notify"}:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            log_file = self.log_dir / f"{run_id}.log"
            entry = {
                "step_id": step.id,
                "type": stype,
                "message": resolved_params.get("message", ""),
                "data": resolved_params.get("data"),
            }
            safe_entry = redact_secrets(entry, secret_tracker)
            with log_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(safe_entry) + "\n")
            return {"logged": True, "file": str(log_file), "entry": safe_entry}

        raise StepExecutionError(f"Unsupported step type: '{stype}'")

    def _execute_step_with_retry(
        self,
        step: StepDefinition,
        context: dict[str, Any],
        run_id: str,
        secret_tracker: set[str],
    ) -> StepResult:
        started_at = self.clock()
        resolved_params = resolve_value(step.params, context, secret_tracker)
        if not isinstance(resolved_params, dict):
            resolved_params = {"value": resolved_params}

        max_attempts = step.retry.max_attempts
        last_error: str | None = None

        for attempt in range(1, max_attempts + 1):
            try:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(
                        self._run_step_once,
                        step,
                        resolved_params,
                        run_id,
                        secret_tracker,
                    )
                    output = future.result(timeout=step.timeout_seconds)

                finished_at = self.clock()
                safe_inputs = redact_secrets(resolved_params, secret_tracker)
                safe_output = redact_secrets(output, secret_tracker)
                return StepResult(
                    step_id=step.id,
                    status="succeeded",
                    attempts=attempt,
                    started_at=started_at,
                    finished_at=finished_at,
                    duration_ms=round((finished_at - started_at) * 1000.0, 3),
                    inputs=safe_inputs,
                    output=safe_output,
                )
            except FuturesTimeoutError:
                last_error = f"Step '{step.id}' timed out after {step.timeout_seconds}s"
            except Exception as exc:  # noqa: BLE001
                last_error = str(exc)

            if attempt < max_attempts:
                backoff = step.retry.backoff_seconds * (
                    step.retry.backoff_multiplier ** (attempt - 1)
                )
                self.sleeper(backoff)

        finished_at = self.clock()
        safe_inputs = redact_secrets(resolved_params, secret_tracker)
        safe_error = redact_secrets(last_error or "Unknown step error", secret_tracker)
        return StepResult(
            step_id=step.id,
            status="failed",
            attempts=max_attempts,
            started_at=started_at,
            finished_at=finished_at,
            duration_ms=round((finished_at - started_at) * 1000.0, 3),
            inputs=safe_inputs,
            error=safe_error,
        )

    def execute(
        self,
        workflow: WorkflowDefinition,
        *,
        trigger_type: TriggerType = "manual",
        trigger_payload: dict[str, Any] | None = None,
        run_id: str | None = None,
    ) -> RunRecord:
        """Execute a workflow DAG and return its redacted RunRecord."""
        run_id = run_id or uuid.uuid4().hex[:12]
        payload = dict(trigger_payload or {})
        run_started = self.clock()
        secret_tracker: set[str] = set()
        secrets_map = build_secrets_map(self.env)

        context: dict[str, Any] = {
            "trigger": {"type": trigger_type, "payload": payload},
            "steps": {},
            "secrets": secrets_map,
        }
        steps_by_id = {s.id: s for s in workflow.steps}
        results: dict[str, StepResult] = {
            s.id: StepResult(step_id=s.id, status="pending") for s in workflow.steps
        }

        levels = topological_levels(workflow.steps)
        run_status: str = "succeeded"
        run_error: str | None = None
        aborted = False

        for level in levels:
            if aborted or (self.clock() - run_started) > workflow.max_duration_seconds:
                if not aborted and (self.clock() - run_started) > workflow.max_duration_seconds:
                    run_status = "timed_out"
                    run_error = (
                        f"Workflow exceeded max_duration_seconds={workflow.max_duration_seconds}"
                    )
                for sid in level:
                    results[sid] = StepResult(step_id=sid, status="skipped")
                continue

            to_run: list[StepDefinition] = []
            for sid in level:
                step = steps_by_id[sid]
                dep_blocked = any(
                    results[dep].status in {"skipped", "failed"}
                    and not steps_by_id[dep].continue_on_error
                    for dep in step.depends_on
                )
                if dep_blocked:
                    results[sid] = StepResult(step_id=sid, status="skipped")
                    continue

                if step.when:
                    try:
                        should_run = _evaluate_when(step.when, context, secret_tracker)
                    except Exception as exc:  # noqa: BLE001
                        results[sid] = StepResult(
                            step_id=sid,
                            status="failed",
                            error=redact_secrets(str(exc), secret_tracker),
                        )
                        if not step.continue_on_error:
                            run_status = "failed"
                            run_error = results[sid].error
                            if workflow.fail_fast:
                                aborted = True
                        continue
                    if not should_run:
                        results[sid] = StepResult(step_id=sid, status="skipped")
                        continue

                to_run.append(step)

            if not to_run:
                continue

            if len(to_run) == 1:
                step = to_run[0]
                res = self._execute_step_with_retry(step, context, run_id, secret_tracker)
                level_results = [res]
            else:
                with ThreadPoolExecutor(max_workers=len(to_run)) as pool:
                    futures = [
                        pool.submit(
                            self._execute_step_with_retry, s, context, run_id, secret_tracker
                        )
                        for s in to_run
                    ]
                    level_results = [f.result() for f in futures]

            for res in level_results:
                results[res.step_id] = res
                context["steps"][res.step_id] = {
                    "status": res.status,
                    "output": res.output,
                    "error": res.error,
                }
                if res.status == "failed":
                    step = steps_by_id[res.step_id]
                    if not step.continue_on_error:
                        run_status = "failed"
                        run_error = res.error
                        if workflow.fail_fast:
                            aborted = True

            if (self.clock() - run_started) > workflow.max_duration_seconds:
                run_status = "timed_out"
                run_error = (
                    f"Workflow exceeded max_duration_seconds={workflow.max_duration_seconds}"
                )
                aborted = True

        run_finished = self.clock()
        return RunRecord(
            run_id=run_id,
            workflow_id=workflow.id,
            trigger_type=trigger_type,
            trigger_payload=redact_secrets(payload, secret_tracker),
            status=run_status,  # type: ignore[arg-type]
            started_at=run_started,
            finished_at=run_finished,
            duration_ms=round((run_finished - run_started) * 1000.0, 3),
            error=redact_secrets(run_error, secret_tracker) if run_error else None,
            steps=results,
        )
