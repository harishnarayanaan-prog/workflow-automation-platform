"""Pydantic v2 schemas for FlowForge workflows, steps, triggers, and run records."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

TriggerType = Literal["manual", "webhook", "schedule"]
StepType = Literal["http_request", "transform", "condition", "delay", "llm", "log", "notify"]
StepStatus = Literal["pending", "running", "succeeded", "failed", "skipped"]
RunStatus = Literal["pending", "running", "succeeded", "failed", "timed_out"]

_ID_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")


class RetryPolicy(BaseModel):
    """Retry configuration with exponential backoff for a single step."""

    max_attempts: int = Field(default=1, ge=1, le=10)
    backoff_seconds: float = Field(default=0.5, ge=0.0, le=60.0)
    backoff_multiplier: float = Field(default=2.0, ge=1.0, le=10.0)


class TriggerConfig(BaseModel):
    """Workflow trigger definition."""

    type: TriggerType = "manual"
    interval_seconds: int | None = Field(default=None, gt=0)
    secret_env: str | None = None

    @model_validator(mode="after")
    def _validate_schedule_interval(self) -> TriggerConfig:
        if self.type == "schedule" and self.interval_seconds is None:
            raise ValueError("schedule trigger requires interval_seconds > 0")
        return self


class StepDefinition(BaseModel):
    """Single step in a workflow DAG."""

    id: str
    type: StepType
    params: dict[str, Any] = Field(default_factory=dict)
    depends_on: list[str] = Field(default_factory=list)
    retry: RetryPolicy = Field(default_factory=RetryPolicy)
    timeout_seconds: float = Field(default=10.0, gt=0.0, le=300.0)
    continue_on_error: bool = False
    when: str | None = None

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not _ID_PATTERN.match(value):
            raise ValueError(
                f"Invalid step id '{value}': must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,63}}$"
            )
        return value


class WorkflowDefinition(BaseModel):
    """Complete workflow definition."""

    id: str
    name: str = Field(min_length=1, max_length=128)
    description: str = ""
    trigger: TriggerConfig = Field(default_factory=TriggerConfig)
    steps: list[StepDefinition] = Field(min_length=1)
    fail_fast: bool = True
    max_steps: int = Field(default=50, ge=1, le=500)
    max_duration_seconds: float = Field(default=60.0, gt=0.0, le=3600.0)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not _ID_PATTERN.match(value):
            raise ValueError(
                f"Invalid workflow id '{value}': must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,63}}$"
            )
        return value


class StepResult(BaseModel):
    """Execution result of a single step within a run."""

    step_id: str
    status: StepStatus
    attempts: int = 0
    started_at: float | None = None
    finished_at: float | None = None
    duration_ms: float | None = None
    inputs: dict[str, Any] = Field(default_factory=dict)
    output: Any = None
    error: str | None = None


class RunRecord(BaseModel):
    """Persisted record of a single workflow execution."""

    run_id: str
    workflow_id: str
    trigger_type: TriggerType
    trigger_payload: dict[str, Any] = Field(default_factory=dict)
    status: RunStatus
    started_at: float
    finished_at: float | None = None
    duration_ms: float | None = None
    error: str | None = None
    steps: dict[str, StepResult] = Field(default_factory=dict)
