"""Workflow loader and DAG validator (YAML/JSON + topological cycle detection)."""

from __future__ import annotations

import json
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from flowforge.models import StepDefinition, WorkflowDefinition


class WorkflowValidationError(ValueError):
    """Raised when a workflow definition fails schema or DAG validation."""


def topological_levels(steps: list[StepDefinition]) -> list[list[str]]:
    """Return step IDs grouped into topological execution levels.

    Steps in the same level have all dependencies satisfied and can run in parallel.
    Raises WorkflowValidationError on duplicate IDs, unknown dependencies, or cycles.
    """
    seen: set[str] = set()
    by_id: dict[str, StepDefinition] = {}
    for step in steps:
        if step.id in seen:
            raise WorkflowValidationError(f"Duplicate step id: '{step.id}'")
        seen.add(step.id)
        by_id[step.id] = step

    in_degree: dict[str, int] = {step.id: 0 for step in steps}
    dependents: dict[str, list[str]] = defaultdict(list)

    for step in steps:
        for dep in step.depends_on:
            if dep == step.id:
                raise WorkflowValidationError(f"Step '{step.id}' cannot depend on itself")
            if dep not in by_id:
                raise WorkflowValidationError(
                    f"Step '{step.id}' has unknown dependency '{dep}'"
                )
            dependents[dep].append(step.id)
            in_degree[step.id] += 1

    queue: deque[str] = deque(
        step.id for step in steps if in_degree[step.id] == 0
    )
    levels: list[list[str]] = []
    visited = 0

    while queue:
        level_size = len(queue)
        current_level: list[str] = []
        for _ in range(level_size):
            node = queue.popleft()
            current_level.append(node)
            visited += 1
            for nxt in dependents[node]:
                in_degree[nxt] -= 1
                if in_degree[nxt] == 0:
                    queue.append(nxt)
        levels.append(current_level)

    if visited != len(steps):
        cycle_nodes = sorted(nid for nid, deg in in_degree.items() if deg > 0)
        raise WorkflowValidationError(
            f"Cycle detected in workflow steps: {', '.join(cycle_nodes)}"
        )

    return levels


def validate_workflow_dict(data: Any) -> WorkflowDefinition:
    """Validate a raw dict against WorkflowDefinition and DAG rules."""
    if not isinstance(data, dict):
        raise WorkflowValidationError("Workflow definition must be a mapping/object")

    try:
        workflow = WorkflowDefinition.model_validate(data)
    except ValidationError as exc:
        raise WorkflowValidationError(f"Schema validation failed: {exc}") from exc

    if len(workflow.steps) > workflow.max_steps:
        raise WorkflowValidationError(
            f"Workflow has {len(workflow.steps)} steps, exceeding max_steps={workflow.max_steps}"
        )

    topological_levels(workflow.steps)
    return workflow


def load_workflow_text(content: str, fmt: str = "yaml") -> WorkflowDefinition:
    """Parse YAML or JSON text and validate as a WorkflowDefinition."""
    fmt_lower = fmt.lower().lstrip(".")
    try:
        if fmt_lower == "json":
            raw = json.loads(content)
        elif fmt_lower in {"yaml", "yml"}:
            raw = yaml.safe_load(content)
        else:
            raise WorkflowValidationError(f"Unsupported workflow format: '{fmt}'")
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise WorkflowValidationError(f"Failed to parse {fmt_lower}: {exc}") from exc

    return validate_workflow_dict(raw)


def load_workflow_file(path: Path | str) -> WorkflowDefinition:
    """Load and validate a workflow definition from a YAML or JSON file."""
    file_path = Path(path)
    if not file_path.is_file():
        raise WorkflowValidationError(f"Workflow file not found: {file_path}")

    suffix = file_path.suffix.lower().lstrip(".")
    fmt = "json" if suffix == "json" else "yaml"
    content = file_path.read_text(encoding="utf-8")
    return load_workflow_text(content, fmt=fmt)
