"""Cloud LLM provider abstraction.

Providers
---------
mock      — returns a deterministic echo response; no network call; used in tests.
openai    — OpenAI Chat Completions API (also works with compatible endpoints).
anthropic — Anthropic Messages API (placeholder; needs `anthropic` extra installed).

All providers accept a sanitized prompt (PII already replaced) and return a str.
A dry_run flag makes every provider return a mock response without a network call.
"""
from __future__ import annotations

import json
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import GatewayConfig


class BaseCloudClient(ABC):
    """Send a sanitized prompt and return the LLM's text response."""

    @abstractmethod
    def complete(self, prompt: str, *, dry_run: bool = False) -> str: ...


# ---------------------------------------------------------------------------
# Mock client
# ---------------------------------------------------------------------------


class MockCloudClient(BaseCloudClient):
    """Deterministic echo client for testing — never makes network calls."""

    def __init__(self, response_template: str = "Mock response for: {prompt}") -> None:
        self._template = response_template

    def complete(self, prompt: str, *, dry_run: bool = False) -> str:
        return self._template.format(prompt=prompt[:80])


# ---------------------------------------------------------------------------
# OpenAI-compatible client
# ---------------------------------------------------------------------------


class OpenAICloudClient(BaseCloudClient):
    def __init__(self, config: "GatewayConfig") -> None:
        self._config = config

    def complete(self, prompt: str, *, dry_run: bool = False) -> str:
        if dry_run or not self._config.openai_api_key:
            return f"[DRY RUN] Would have sent to {self._config.model}: {prompt[:80]}..."

        try:
            import openai  # noqa: PLC0415
        except ImportError as exc:
            raise RuntimeError(
                "openai package not installed. Run: pip install privacy-llm-gateway[openai]"
            ) from exc

        client = openai.OpenAI(
            api_key=self._config.openai_api_key,
            base_url=self._config.openai_base_url,
        )
        response = client.chat.completions.create(
            model=self._config.model,
            messages=[{"role": "user", "content": prompt}],
        )
        return response.choices[0].message.content or ""


# ---------------------------------------------------------------------------
# Anthropic client
# ---------------------------------------------------------------------------


class AnthropicCloudClient(BaseCloudClient):
    def __init__(self, config: "GatewayConfig") -> None:
        self._config = config

    def complete(self, prompt: str, *, dry_run: bool = False) -> str:
        if dry_run or not self._config.anthropic_api_key:
            return f"[DRY RUN] Would have sent to {self._config.model}: {prompt[:80]}..."

        try:
            import anthropic  # noqa: PLC0415
        except ImportError as exc:
            raise RuntimeError(
                "anthropic package not installed. Run: pip install privacy-llm-gateway[anthropic]"
            ) from exc

        client = anthropic.Anthropic(api_key=self._config.anthropic_api_key)
        message = client.messages.create(
            model=self._config.model,
            max_tokens=1024,
            messages=[{"role": "user", "content": prompt}],
        )
        return message.content[0].text if message.content else ""


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def build_client(config: "GatewayConfig") -> BaseCloudClient:
    provider = config.provider.lower()
    if provider == "mock":
        return MockCloudClient()
    if provider == "openai":
        return OpenAICloudClient(config)
    if provider == "anthropic":
        return AnthropicCloudClient(config)
    raise ValueError(f"Unknown provider: {provider!r}. Choose mock | openai | anthropic.")
