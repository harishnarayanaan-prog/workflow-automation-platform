# FlowForge Security Model

## 1. No Arbitrary Code Execution

- Workflow steps are strictly typed (`http_request`, `transform`, `condition`, `delay`, `llm`, `log`, `notify`). Shell execution and Python `eval`/`exec` step types are rejected at schema validation.
- Template expressions (`{{ ... }}`) only allow dot-path lookups under `trigger`, `steps`, and `secrets`. Dunder attributes (`__class__`, `__import__`), function calls, and traversal characters are rejected with `TemplateSecurityError`.
- Resolved values from webhook payloads or upstream steps are never re-parsed as templates, preventing prompt/template injection from altering workflow structure.

## 2. SSRF Protection (`http_request`)

- Only `http` and `https` schemes are permitted (`file://`, `ftp://`, etc. are blocked).
- URLs containing userinfo (`user:pass@host`) and non-standard ports (anything other than `80` / `443`, unless explicitly overridden) are blocked.
- Literal `localhost` and `.localhost` hostnames are blocked.
- Legacy IPv4 notations (decimal like `2130706433`, octal like `0177.0.0.1`) and IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`) are normalized and checked.
- **DNS-rebinding mitigation (IP pinning & TLS verification):** `resolve_and_pin_http_url` resolves DNS once, validates every returned IP against loopback, private, link-local (`169.254.0.0/16` cloud metadata), CGNAT (`100.64.0.0/10`), multicast, reserved, and unspecified ranges, and connects directly to the pinned IP while preserving the original `Host` header and TLS `sni_hostname` extension. `tests/test_tls_pinning.py` verifies via AST and unit tests that `verify=False` is never passed in `src/flowforge` (`Unit-test verified`). `scripts/live_tls_check.py` (run outside the sandbox) verified against live endpoints that `https://example.com/` succeeds (`200`) while `https://wrong.host.badssl.com/` (hostname mismatch) and `https://expired.badssl.com/` (expired cert) both fail TLS verification (`Live-smoke verified`). DNS-rebinding race timing itself remains `Mock-verified` via fake resolver + `MockTransport`.
- Automatic HTTP redirects are disabled; every `Location` redirect target is re-resolved, re-validated, and re-pinned before following (up to `max_redirects`).
- Optional `allowed_domains` allowlist and `max_bytes` response size limit are enforced.

## 3. Webhook Authentication & Idempotency

- `X-FlowForge-Signature` (`sha256=<hex>`) is verified over `<timestamp>.<raw_body>` using constant-time `hmac.compare_digest`.
- `X-FlowForge-Timestamp` must fall within `replay_window_seconds`, and `(timestamp, signature)` pairs are tracked to block replays.
- Payload size is bounded by `max_payload_bytes` (`413` on overflow) and invalid JSON returns `422`.
- `Idempotency-Key` deduplicates repeated deliveries per workflow.

## 4. Secret Handling

- Workflows reference secrets by name (`{{ secrets.API_TOKEN }}`), resolved from environment variables.
- Resolved secret values are tracked per run and masked with `***REDACTED***` in `StepResult` inputs/outputs/errors, `RunRecord` error fields, API responses, SQLite records, and `log`/`notify` files.
