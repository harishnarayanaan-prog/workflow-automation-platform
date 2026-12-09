"""Safe template path resolver and secret redaction utilities.

Never uses eval, exec, or Jinja. Only supports dot-path lookups into
`trigger`, `steps`, and `secrets`.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from typing import Any

_TEMPLATE_PATTERN = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
_EXACT_TEMPLATE_PATTERN = re.compile(r"^\{\{\s*([^{}]+?)\s*\}\}$")
_SAFE_PATH_PATTERN = re.compile(r"^[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*$")
_ALLOWED_ROOTS = frozenset({"trigger", "steps", "secrets"})
REDACTED_VALUE = "***REDACTED***"


class TemplateSecurityError(ValueError):
    """Raised when a template expression attempts forbidden syntax or roots."""


class TemplateResolutionError(KeyError):
    """Raised when a valid template path cannot be resolved in context."""


def _validate_path(expr: str) -> list[str]:
    """Validate that expr is a safe dot-path under an allowed root."""
    if "__" in expr or not _SAFE_PATH_PATTERN.match(expr):
        raise TemplateSecurityError(f"Forbidden template expression: '{expr}'")
    parts = expr.split(".")
    if parts[0] not in _ALLOWED_ROOTS:
        raise TemplateSecurityError(
            f"Template root '{parts[0]}' is not allowed; use trigger, steps, or secrets"
        )
    if any(part.startswith("_") for part in parts):
        raise TemplateSecurityError(f"Private/dunder attribute access forbidden: '{expr}'")
    return parts


def _lookup_path(parts: list[str], context: Mapping[str, Any], secret_tracker: set[str]) -> Any:
    """Resolve validated dot-path parts against context."""
    root = parts[0]
    if root == "secrets":
        if len(parts) != 2:
            raise TemplateSecurityError("Secret references must have the form secrets.<NAME>")
        secret_name = parts[1]
        secrets_map = context.get("secrets", {})
        if secret_name not in secrets_map:
            raise TemplateResolutionError(f"Secret '{secret_name}' is not set")
        val = str(secrets_map[secret_name])
        if val:
            secret_tracker.add(val)
        return val

    current: Any = context
    for part in parts:
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(current):
                current = current[idx]
            else:
                path_str = ".".join(parts)
                raise TemplateResolutionError(
                    f"Index {idx} out of range in path '{path_str}'"
                )
        else:
            raise TemplateResolutionError(f"Path not found: '{'.'.join(parts)}'")
    return current


def resolve_value(
    value: Any,
    context: Mapping[str, Any],
    secret_tracker: set[str] | None = None,
) -> Any:
    """Safely resolve templates in strings, dicts, and lists without re-evaluating data."""
    tracker = secret_tracker if secret_tracker is not None else set()

    if isinstance(value, str):
        exact = _EXACT_TEMPLATE_PATTERN.match(value)
        if exact:
            parts = _validate_path(exact.group(1))
            return _lookup_path(parts, context, tracker)

        def _replace(match: re.Match[str]) -> str:
            parts = _validate_path(match.group(1))
            resolved = _lookup_path(parts, context, tracker)
            return "" if resolved is None else str(resolved)

        return _TEMPLATE_PATTERN.sub(_replace, value)

    if isinstance(value, list):
        return [resolve_value(item, context, tracker) for item in value]

    if isinstance(value, dict):
        return {k: resolve_value(v, context, tracker) for k, v in value.items()}

    return value


def redact_secrets(value: Any, secrets: set[str] | list[str]) -> Any:
    """Recursively mask any resolved secret values in strings, lists, and dicts."""
    active_secrets = sorted((s for s in secrets if s), key=len, reverse=True)
    if not active_secrets:
        return value

    if isinstance(value, str):
        masked = value
        for secret in active_secrets:
            if secret in masked:
                masked = masked.replace(secret, REDACTED_VALUE)
        return masked

    if isinstance(value, list):
        return [redact_secrets(item, active_secrets) for item in value]

    if isinstance(value, dict):
        return {k: redact_secrets(v, active_secrets) for k, v in value.items()}

    return value


def build_secrets_map(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a copy of environment variables available for {{ secrets.<NAME> }}."""
    source = env if env is not None else os.environ
    return dict(source)
