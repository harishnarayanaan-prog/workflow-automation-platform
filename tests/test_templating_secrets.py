"""Tests for safe templating, injection prevention, and secret redaction."""

from __future__ import annotations

import pytest

from flowforge.templating import (
    REDACTED_VALUE,
    TemplateResolutionError,
    TemplateSecurityError,
    build_secrets_map,
    redact_secrets,
    resolve_value,
)


def test_resolve_valid_paths() -> None:
    ctx = {
        "trigger": {"payload": {"user": {"name": "Alice"}, "items": ["x", "y"]}},
        "steps": {"fetch": {"output": {"status": 200, "body": {"ok": True}}}},
        "secrets": {"API_TOKEN": "super-secret-123"},
    }
    tracker: set[str] = set()

    assert resolve_value("Hello {{ trigger.payload.user.name }}", ctx, tracker) == "Hello Alice"
    assert resolve_value("{{ steps.fetch.output.body.ok }}", ctx, tracker) is True
    assert resolve_value("{{ trigger.payload.items.1 }}", ctx, tracker) == "y"
    assert (
        resolve_value("Bearer {{ secrets.API_TOKEN }}", ctx, tracker)
        == "Bearer super-secret-123"
    )
    assert "super-secret-123" in tracker


@pytest.mark.parametrize(
    "malicious_template",
    [
        pytest.param("{{ __import__('os').system('id') }}", id="dunder-import"),
        pytest.param("{{ trigger.__class__.__mro__ }}", id="dunder-class-mro"),
        pytest.param("{{ steps._private.output }}", id="leading-underscore"),
        pytest.param("{{ os.environ.PATH }}", id="disallowed-root-os"),
        pytest.param("{{ eval('1+1') }}", id="eval-call"),
        pytest.param("{{ ../etc/passwd }}", id="path-traversal"),
        pytest.param("{{ secrets.API_TOKEN.extra }}", id="nested-secret-path"),
    ],
)
def test_template_injection_rejected(malicious_template: str) -> None:
    ctx = {"trigger": {"payload": {}}, "steps": {}, "secrets": {"API_TOKEN": "tok"}}
    with pytest.raises(TemplateSecurityError):
        resolve_value(malicious_template, ctx)


def test_prompt_injection_in_data_is_not_evaluated() -> None:
    """Data containing {{ ... }} from a webhook payload must remain literal text."""
    ctx = {
        "trigger": {"payload": {"msg": "{{ __import__('os') }}"}},
        "steps": {},
        "secrets": {},
    }
    result = resolve_value({"echo": "{{ trigger.payload.msg }}"}, ctx)
    assert result == {"echo": "{{ __import__('os') }}"}


def test_missing_path_raises_resolution_error() -> None:
    ctx = {"trigger": {"payload": {}}, "steps": {}, "secrets": {}}
    with pytest.raises(TemplateResolutionError):
        resolve_value("{{ secrets.MISSING_KEY }}", ctx)


def test_secret_redaction_nested() -> None:
    secrets = {"s3cr3t-token", "another-secret"}
    payload = {
        "header": "Bearer s3cr3t-token",
        "nested": ["ok", {"k": "prefix-another-secret-suffix"}],
        "num": 42,
    }
    masked = redact_secrets(payload, secrets)
    assert masked == {
        "header": f"Bearer {REDACTED_VALUE}",
        "nested": ["ok", {"k": f"prefix-{REDACTED_VALUE}-suffix"}],
        "num": 42,
    }


def test_build_secrets_map() -> None:
    env = build_secrets_map({"MY_KEY": "val"})
    assert env == {"MY_KEY": "val"}
