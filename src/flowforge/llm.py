"""LLM provider interface with deterministic offline mock default."""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any, Protocol


class LLMProvider(Protocol):
    """Interface for text generation providers."""

    provider_label: str

    def generate(self, prompt: str, system: str = "", max_tokens: int = 256) -> dict[str, Any]:
        """Generate a completion response for the given prompt."""
        ...


class MockLLMProvider:
    """Deterministic offline mock provider (never calls an external LLM)."""

    provider_label = "mock, no LLM"

    def generate(self, prompt: str, system: str = "", max_tokens: int = 256) -> dict[str, Any]:
        clean_prompt = " ".join(prompt.strip().split())
        preview = clean_prompt[:120] + ("..." if len(clean_prompt) > 120 else "")
        summary = f"[mock, no LLM] Processed prompt ({len(clean_prompt)} chars): {preview}"
        return {
            "provider": self.provider_label,
            "text": summary[:max_tokens] if max_tokens > 0 else summary,
            "prompt_chars": len(prompt),
            "system_provided": bool(system.strip()),
        }


def get_llm_provider(env: Mapping[str, str] | None = None) -> LLMProvider:
    """Return configured LLMProvider, defaulting to deterministic MockLLMProvider."""
    source = env if env is not None else os.environ
    mode = source.get("FLOWFORGE_LLM_PROVIDER", "mock").strip().lower()
    if mode in ("", "mock"):
        return MockLLMProvider()
    raise ValueError(
        f"Unsupported or unconfigured FLOWFORGE_LLM_PROVIDER='{mode}'. "
        "Use 'mock' for offline execution."
    )
