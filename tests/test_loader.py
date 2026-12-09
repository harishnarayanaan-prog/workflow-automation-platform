"""Tests for workflow loading, schema validation, and DAG cycle detection."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowforge.loader import (
    WorkflowValidationError,
    load_workflow_file,
    load_workflow_text,
    topological_levels,
    validate_workflow_dict,
)


def _base_workflow(**overrides: object) -> dict:
    data: dict = {
        "id": "wf-1",
        "name": "Sample Workflow",
        "trigger": {"type": "manual"},
        "steps": [
            {"id": "s1", "type": "transform", "params": {"template": "hi"}},
        ],
    }
    data.update(overrides)
    return data


def test_load_yaml_and_json_files(tmp_path: Path) -> None:
    wf_dict = _base_workflow(
        steps=[
            {"id": "a", "type": "transform", "params": {"x": 1}},
            {"id": "b", "type": "log", "depends_on": ["a"], "params": {"message": "ok"}},
        ]
    )
    yaml_path = tmp_path / "wf.yaml"
    yaml_path.write_text(
        "id: wf-1\nname: Sample Workflow\ntrigger:\n  type: manual\nsteps:\n"
        "  - id: a\n    type: transform\n    params: {x: 1}\n"
        "  - id: b\n    type: log\n    depends_on: [a]\n    params: {message: ok}\n",
        encoding="utf-8",
    )
    json_path = tmp_path / "wf.json"
    json_path.write_text(json.dumps(wf_dict), encoding="utf-8")

    wf_yaml = load_workflow_file(yaml_path)
    wf_json = load_workflow_file(json_path)
    assert wf_yaml.id == "wf-1"
    assert wf_json.id == "wf-1"
    assert topological_levels(wf_yaml.steps) == [["a"], ["b"]]


def test_topological_levels_parallel_branches() -> None:
    wf = validate_workflow_dict(
        _base_workflow(
            steps=[
                {"id": "start", "type": "transform"},
                {"id": "left", "type": "transform", "depends_on": ["start"]},
                {"id": "right", "type": "transform", "depends_on": ["start"]},
                {"id": "join", "type": "log", "depends_on": ["left", "right"]},
            ]
        )
    )
    levels = topological_levels(wf.steps)
    assert levels == [["start"], ["left", "right"], ["join"]]


@pytest.mark.parametrize(
    ("steps", "expected_msg"),
    [
        pytest.param(
            [
                {"id": "a", "type": "transform", "depends_on": ["b"]},
                {"id": "b", "type": "transform", "depends_on": ["a"]},
            ],
            "Cycle detected",
            id="two-node-cycle",
        ),
        pytest.param(
            [
                {"id": "a", "type": "transform", "depends_on": ["c"]},
                {"id": "b", "type": "transform", "depends_on": ["a"]},
                {"id": "c", "type": "transform", "depends_on": ["b"]},
            ],
            "Cycle detected",
            id="three-node-cycle",
        ),
        pytest.param(
            [{"id": "a", "type": "transform", "depends_on": ["a"]}],
            "cannot depend on itself",
            id="self-dependency",
        ),
        pytest.param(
            [
                {"id": "dup", "type": "transform"},
                {"id": "dup", "type": "log"},
            ],
            "Duplicate step id",
            id="duplicate-step-id",
        ),
        pytest.param(
            [{"id": "a", "type": "transform", "depends_on": ["missing"]}],
            "unknown dependency",
            id="unknown-dependency",
        ),
        pytest.param(
            [{"id": "a", "type": "shell_exec"}],
            "Schema validation failed",
            id="forbidden-shell-step-type",
        ),
        pytest.param(
            [{"id": "a", "type": "python_eval"}],
            "Schema validation failed",
            id="forbidden-eval-step-type",
        ),
    ],
)
def test_invalid_workflows_rejected(steps: list[dict], expected_msg: str) -> None:
    with pytest.raises(WorkflowValidationError, match=expected_msg):
        validate_workflow_dict(_base_workflow(steps=steps))


def test_max_steps_limit_rejected() -> None:
    steps = [{"id": f"s{i}", "type": "transform"} for i in range(5)]
    with pytest.raises(WorkflowValidationError, match="exceeding max_steps=3"):
        validate_workflow_dict(_base_workflow(steps=steps, max_steps=3))


def test_schedule_trigger_requires_interval() -> None:
    with pytest.raises(WorkflowValidationError, match="interval_seconds"):
        validate_workflow_dict(_base_workflow(trigger={"type": "schedule"}))


def test_invalid_yaml_and_missing_file(tmp_path: Path) -> None:
    with pytest.raises(WorkflowValidationError, match="Failed to parse"):
        load_workflow_text("id: [unclosed", fmt="yaml")
    with pytest.raises(WorkflowValidationError, match="not found"):
        load_workflow_file(tmp_path / "does_not_exist.yaml")
