# FlowForge

A self-hosted, safe, offline-capable workflow automation engine in Python (FastAPI, Pydantic v2, SQLite, Typer) with a React + TypeScript dashboard.

## Features

- **YAML & JSON Workflows**: Validated via Pydantic v2 with topological cycle detection, duplicate-ID checks, and unknown-dependency rejection.
- **Safe Step Types**: `http_request`, `transform`, `condition`, `delay`, `llm`, `log`, `notify` (no shell/command or arbitrary `eval`/`exec` steps).
- **Safe Templating & Secret Redaction**: Dot-path resolution for `trigger`, `steps`, and `secrets` only; resolved secret values are masked with `***REDACTED***` in run records, API responses, and log files.
- **SSRF-Protected HTTP**: Blocks non-`http`/`https` schemes, `localhost`, loopback, private/CGNAT/link-local/cloud-metadata IPs after DNS resolution, and re-validates every redirect target.
- **Resilient Execution**: Dependency-ordered levels with parallel independent steps, retries with exponential backoff, per-step timeouts, max-run-duration guards, and `when` conditional branching.
- **Webhook Security & Idempotency**: Constant-time HMAC-SHA256 verification, timestamp replay window, payload size limit, and `Idempotency-Key` deduplication.
- **Offline Mock LLM**: Deterministic `MockLLMProvider` (`"mock, no LLM"`) enabled by default for offline runs and tests.

## Quickstart

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
copy .env.example .env
```

### CLI

```powershell
.\.venv\Scripts\flowforge.exe validate examples\webhook_alert.yaml
.\.venv\Scripts\flowforge.exe run examples\llm_summary.yaml --payload '{"title":"Test","details":"Offline run"}'
.\.venv\Scripts\flowforge.exe runs
.\.venv\Scripts\flowforge.exe show <run_id>
.\.venv\Scripts\flowforge.exe serve --port 8000
```

### Tests & Lint

```powershell
.\.venv\Scripts\python.exe -m pytest --cov=flowforge --cov-report=term-missing
.\.venv\Scripts\python.exe -m ruff check src tests
```

## API Endpoints

| Method | Path | Description | Status Codes |
| --- | --- | --- | --- |
| `GET` | `/api/health` | Service health and version | `200` |
| `GET` | `/api/workflows` | List registered workflows | `200` |
| `POST` | `/api/workflows` | Register a workflow definition | `201`, `409`, `422` |
| `GET` | `/api/workflows/{id}` | Get workflow definition | `200`, `404` |
| `DELETE` | `/api/workflows/{id}` | Delete workflow definition | `200`, `404` |
| `POST` | `/api/workflows/{id}/run` | Execute workflow manually | `200`, `404` |
| `POST` | `/api/webhooks/{workflow_id}` | Trigger via signed webhook | `200`, `401`, `404`, `413`, `422` |
| `GET` | `/api/runs` | List execution runs | `200` |
| `GET` | `/api/runs/{run_id}` | Get full run record | `200`, `404` |

## Security Model

See [docs/security_model.md](docs/security_model.md) and [docs/architecture.md](docs/architecture.md).

## Limitations

- Single-process SQLite storage; not intended for distributed multi-worker clusters.
- `MockLLMProvider` is offline and deterministic (`"mock, no LLM"`); live external LLM calls require configuring an external provider.
- Schedule triggers use an in-process testable `ScheduleManager` loop rather than an external cron daemon.
