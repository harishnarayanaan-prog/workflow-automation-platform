"""Tests for FlowForge Typer CLI commands and exit codes."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from flowforge.cli import app

runner = CliRunner()


def test_cli_validate_run_runs_show(tmp_path: Path) -> None:
    wf_file = tmp_path / "wf.yaml"
    wf_file.write_text(
        "id: wf-cli\n"
        "name: CLI Workflow\n"
        "trigger:\n"
        "  type: manual\n"
        "steps:\n"
        "  - id: greet\n"
        "    type: transform\n"
        "    params:\n"
        "      template: 'hello {{ trigger.payload.name }}'\n",
        encoding="utf-8",
    )
    db_file = tmp_path / "cli.db"
    log_dir = tmp_path / "logs"

    res_val = runner.invoke(app, ["validate", str(wf_file)])
    assert res_val.exit_code == 0
    assert "Valid workflow 'wf-cli'" in res_val.stdout

    res_run = runner.invoke(
        app,
        [
            "run",
            str(wf_file),
            "--payload",
            '{"name": "World"}',
            "--db",
            str(db_file),
            "--log-dir",
            str(log_dir),
        ],
    )
    assert res_run.exit_code == 0
    run_data = json.loads(res_run.stdout)
    assert run_data["status"] == "succeeded"
    assert run_data["steps"]["greet"]["output"]["result"] == "hello World"
    run_id = run_data["run_id"]

    res_runs = runner.invoke(app, ["runs", "--db", str(db_file)])
    assert res_runs.exit_code == 0
    runs_list = json.loads(res_runs.stdout)
    assert len(runs_list) == 1
    assert runs_list[0]["run_id"] == run_id

    res_show = runner.invoke(app, ["show", run_id, "--db", str(db_file)])
    assert res_show.exit_code == 0
    assert json.loads(res_show.stdout)["run_id"] == run_id


def test_cli_error_exit_codes(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("id: bad\nname: Bad\nsteps: []\n", encoding="utf-8")

    assert runner.invoke(app, ["validate", str(bad_file)]).exit_code == 1
    assert runner.invoke(app, ["validate", str(tmp_path / "missing.yaml")]).exit_code == 1

    good_file = tmp_path / "good.yaml"
    good_file.write_text(
        "id: wf-good\nname: Good\nsteps:\n  - id: s1\n    type: transform\n",
        encoding="utf-8",
    )
    assert (
        runner.invoke(app, ["run", str(good_file), "--payload", "{bad-json"]).exit_code == 1
    )
    assert (
        runner.invoke(app, ["show", "nonexistent", "--db", str(tmp_path / "empty.db")]).exit_code
        == 1
    )
