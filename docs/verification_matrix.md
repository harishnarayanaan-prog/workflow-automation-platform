# FlowForge Verification Matrix

| Feature | Test / Check | Status |
| --- | --- | --- |
| YAML/JSON loading & schema validation | `tests/test_loader.py` | Unit-test verified |
| Cycle, duplicate ID, unknown dep rejection | `tests/test_loader.py` | Unit-test verified |
| Safe templating & injection rejection | `tests/test_templating_secrets.py` | Unit-test verified |
| Secret resolution & redaction | `tests/test_templating_secrets.py`, `tests/test_executor.py`, `tests/test_api.py` | Unit-test verified |
| DAG executor, parallel steps, branching, backoff | `tests/test_executor.py` | Unit-test verified |
| `http_request` SSRF protection, IP pinning & redirects | `tests/test_http_ssrf.py` (IPv6 loopback, mapped IPv6, decimal/octal IP, userinfo, non-standard port, DNS-rebinding pinning, redirect loop, timeouts) | Mock-verified |
| `MockLLMProvider` (`"mock, no LLM"`) | `tests/test_executor.py`, `tests/test_examples.py` | Mock-verified |
| Webhook HMAC-SHA256, replay, size, JSON checks | `tests/test_triggers_webhook.py`, `tests/test_api.py` | Integration-test verified |
| `Idempotency-Key` deduplication | `tests/test_api.py` | Integration-test verified |
| Fake-clock interval `ScheduleManager` | `tests/test_triggers_webhook.py` | Unit-test verified |
| SQLite persistence & concurrent saves | `tests/test_storage.py` | Integration-test verified |
| FastAPI endpoints & status codes | `tests/test_api.py` | Integration-test verified |
| Typer CLI (`validate`, `run`, `runs`, `show`) | `tests/test_cli.py` | Integration-test verified |
| Example workflows (3) | `tests/test_examples.py` | Mock-verified |
| Ruff lint (`src/` & `tests/`) | `ruff check src tests` | Lint verified |
| React dashboard (UI + Vitest + Vite build) | `frontend/src/App.test.tsx`, `npm run lint`, `npm run build` | Build verified |
| Export workflow as n8n-style JSON | — | Pending |
| Live external LLM run with API key | — | Pending |
| Docker / distributed queue worker mode | — | Pending |
