"""LLM provider adapters. No mock provider exists outside the test suite."""

from __future__ import annotations

import time

import httpx

from intelligence.llm.base import (
    ChatMessage,
    LLMNotConfiguredError,
    LLMProviderError,
    LLMResponse,
    ProviderStatus,
)


class DisabledProvider:
    name = "disabled"
    model = ""

    def __init__(self, reason: str = "No LLM provider configured (set AEGIS_LLM_PROVIDER and credentials).") -> None:
        self.reason = reason

    def status(self) -> ProviderStatus:
        return ProviderStatus(self.name, "Not Configured", detail=self.reason)

    def complete(self, messages, *, json_mode=False, temperature=0.0) -> LLMResponse:
        raise LLMNotConfiguredError(self.reason)


class OpenAICompatibleProvider:
    """Adapter for any OpenAI-compatible /chat/completions endpoint (hosted or self-hosted)."""

    name = "openai_compatible"

    def __init__(self, base_url: str, api_key: str, model: str, timeout: float = 60.0,
                 client: httpx.Client | None = None) -> None:
        self.base_url, self.api_key, self.model = base_url.rstrip("/"), api_key, model
        self.client = client or httpx.Client(timeout=timeout)
        self._last_state: tuple[str, str] = ("Not Tested", "Configured but no successful call yet")

    def status(self) -> ProviderStatus:
        return ProviderStatus(self.name, self._last_state[0], self.model, self._last_state[1])

    def complete(self, messages: list[ChatMessage], *, json_mode=False, temperature=0.0) -> LLMResponse:
        body: dict = {"model": self.model, "temperature": temperature,
                      "messages": [{"role": m.role, "content": m.content} for m in messages]}
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        start = time.perf_counter()
        try:
            resp = self.client.post(f"{self.base_url}/chat/completions", json=body,
                                    headers={"Authorization": f"Bearer {self.api_key}"})
            resp.raise_for_status()
            data = resp.json()
            text = data["choices"][0]["message"]["content"] or ""
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
            self._last_state = ("Error", type(exc).__name__)
            raise LLMProviderError(f"LLM call failed: {type(exc).__name__}") from exc
        self._last_state = ("Healthy", "Last call succeeded")
        return LLMResponse(text, data.get("model", self.model), self.name,
                           (time.perf_counter() - start) * 1000, data.get("usage", {}))


def build_provider(provider: str, base_url: str, api_key: str, model: str, timeout: float = 60.0):
    if provider == "openai_compatible":
        if not (base_url and api_key and model):
            return DisabledProvider("openai_compatible selected but AEGIS_LLM_BASE_URL/API_KEY/MODEL incomplete.")
        return OpenAICompatibleProvider(base_url, api_key, model, timeout)
    if provider in ("", "disabled"):
        return DisabledProvider()
    return DisabledProvider(f"Unknown LLM provider '{provider}'.")
