# FlowForge Architecture

FlowForge separates workflow definition validation, safe templating, DAG execution, trigger verification, persistence, and HTTP/CLI interfaces into dedicated modules.

```mermaid
flowchart TD
    CLI["CLI (cli.py)"] --> Loader["Loader & DAG Validator (loader.py)"]
    API["FastAPI Server (api.py)"] --> Loader
    API --> Webhook["WebhookVerifier (triggers.py)"]
    API --> Store["SQLiteStorage (storage.py)"]
    CLI --> Store
    CLI --> Exec["WorkflowExecutor (executor.py)"]
    API --> Exec
    Sched["ScheduleManager (triggers.py)"] --> Exec
    Exec --> Tpl["Safe Templating & Redaction (templating.py)"]
    Exec --> HTTP["SSRF-Safe HTTP Client (http_client.py)"]
    Exec --> LLM["LLMProvider / Mock (llm.py)"]
    Exec --> Store
```

## Module Responsibilities

- `models.py`: Pydantic v2 schemas (`WorkflowDefinition`, `StepDefinition`, `RunRecord`, `StepResult`).
- `loader.py`: YAML/JSON parsing and Kahn's topological sort for cycle detection.
- `templating.py`: Restricted `{{ trigger.* | steps.* | secrets.* }}` path resolver and secret masker.
- `http_client.py`: SSRF-safe `httpx` wrapper with DNS resolution checks and per-redirect re-validation.
- `llm.py`: `LLMProvider` protocol and deterministic `MockLLMProvider` (`"mock, no LLM"`).
- `executor.py`: Level-parallel DAG execution, retries with exponential backoff, timeouts, and `when` branching.
- `triggers.py`: HMAC-SHA256 webhook verification with replay protection and `ScheduleManager`.
- `storage.py`: Thread-safe SQLite persistence for workflows, runs, and idempotency keys.
- `api.py`: FastAPI endpoints with CORS restricted to local Vite origin.
- `cli.py`: Typer CLI (`validate`, `run`, `serve`, `runs`, `show`).
