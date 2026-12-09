# FlowForge Security Model

## 1. No Arbitrary Code Execution

- Workflow steps are strictly typed (`http_request`, `transform`, `condition`, `delay`, `llm`, `log`, `notify`). Shell execution and Python `eval`/`exec` step types are rejected at schema validation.
- Template expressions (`{{ ... }}`) only allow dot-path lookups under `trigger`, `steps`, and `secrets`. Dunder attributes (`__class__`, `__import__`), function calls, and traversal characters are rejected with `TemplateSecurityError`.
- Resolved values from webhook payloads or upstream steps are never re-parsed as templates, preventing prompt/template injection from altering workflow structure.

## 2. SSRF Protection (`http_request`)

- Only `http` and `https` schemes are permitted (`file://`, `ftp://`, etc. are blocked).
- Literal `localhost` and `.localhost` hostnames are blocked.
- Hostnames are resolved via DNS before connecting, and every resolved IP is checked against loopback, private, link-local (`169.254.0.0/16` cloud metadata), CGNAT (`100.64.0.0/10`), multicast, reserved, and unspecified ranges.
- Automatic HTTP redirects are disabled; every `Location` redirect target is re-validated before following.
- Optional `allowed_domains` allowlist and `max_bytes` response size limit are enforced.

## 3. Webhook Authentication & Idempotency

- `X-FlowForge-Signature` (`sha256=<hex>`) is verified over `<timestamp>.<raw_body>` using constant-time `hmac.compare_digest`.
- `X-FlowForge-Timestamp` must fall within `replay_window_seconds`, and `(timestamp, signature)` pairs are tracked to block replays.
- Payload size is bounded by `max_payload_bytes` (`413` on overflow) and invalid JSON returns `422`.
- `Idempotency-Key` deduplicates repeated deliveries per workflow.

## 4. Secret Handling

- Workflows reference secrets by name (`{{ secrets.API_TOKEN }}`), resolved from environment variables.
- Resolved secret values are tracked per run and masked with `***REDACTED***` in `StepResult` inputs/outputs/errors, `RunRecord` error fields, API responses, SQLite records, and `log`/`notify` files.
