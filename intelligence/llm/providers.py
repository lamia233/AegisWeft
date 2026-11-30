"""LLM provider adapters. No mock provider exists outside the test suite."""

from __future__ import annotations

import logging
import time

import httpx

from intelligence.llm.base import (
    ChatMessage,
    LLMNotConfiguredError,
    LLMProviderError,
    LLMResponse,
    ProviderStatus,
)

log = logging.getLogger("aegisweft.llm")

# Transient failures worth retrying; client errors (4xx except 408/429) are not retried.
_RETRY_STATUS = {408, 409, 425, 429, 500, 502, 503, 504}


class DisabledProvider:
    name = "disabled"
    model = ""

    def __init__(self, reason: str = "No LLM provider configured (set AEGIS_LLM_PROVIDER and credentials).",
                 state: str = "Not Configured") -> None:
        self.reason, self.state = reason, state

    def status(self) -> ProviderStatus:
        return ProviderStatus(self.name, self.state, detail=self.reason)

    def complete(self, messages, *, json_mode=False, temperature=0.0, max_tokens=None) -> LLMResponse:
        raise LLMNotConfiguredError(self.reason)


class OpenAICompatibleProvider:
    """Adapter for any OpenAI-compatible /chat/completions endpoint (hosted, or local e.g. Ollama/vLLM).

    The API key is optional because local servers usually do not require one. It is never logged.
    """

    name = "openai_compatible"

    def __init__(self, base_url: str, api_key: str, model: str, timeout: float = 60.0,
                 client: httpx.Client | None = None, max_retries: int = 2, backoff_seconds: float = 1.0,
                 max_tokens: int = 1024, seed: int | None = None, json_mode: bool = True,
                 temperature: float = 0.0) -> None:
        self.base_url, self.api_key, self.model = base_url.rstrip("/"), api_key, model
        self.client = client or httpx.Client(timeout=timeout)
        self.timeout, self.max_retries, self.backoff = timeout, max(0, max_retries), backoff_seconds
        self.max_tokens, self.seed, self.json_mode = max_tokens, seed, json_mode
        self.temperature = temperature
        self._last_state: tuple[str, str] = ("Not Tested", "Configured; no call made yet")

    def status(self) -> ProviderStatus:
        return ProviderStatus(self.name, self._last_state[0], self.model, self._last_state[1])

    def describe(self) -> dict:
        """Non-secret configuration recorded with experiments."""
        return {"provider": self.name, "base_url": self.base_url, "model": self.model, "timeout_s": self.timeout,
                "max_retries": self.max_retries, "max_tokens": self.max_tokens, "seed": self.seed,
                "json_mode": self.json_mode, "temperature": self.temperature, "api_key_set": bool(self.api_key)}

    def complete(self, messages: list[ChatMessage], *, json_mode=False, temperature=0.0,
                 max_tokens: int | None = None) -> LLMResponse:
        body: dict = {"model": self.model, "temperature": temperature, "max_tokens": max_tokens or self.max_tokens,
                      "messages": [{"role": m.role, "content": m.content} for m in messages]}
        if json_mode and self.json_mode:
            body["response_format"] = {"type": "json_object"}
        if self.seed is not None:
            body["seed"] = self.seed
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        start = time.perf_counter()
        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                resp = self.client.post(f"{self.base_url}/chat/completions", json=body, headers=headers)
                if resp.status_code in _RETRY_STATUS and attempt < self.max_retries:
                    last_exc = httpx.HTTPStatusError(f"HTTP {resp.status_code}", request=resp.request, response=resp)
                    log.warning("llm.retry status=%s attempt=%s", resp.status_code, attempt + 1)
                    time.sleep(self.backoff * (2 ** attempt))
                    continue
                resp.raise_for_status()
                data = resp.json()
                text = data["choices"][0]["message"]["content"] or ""
                break
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    log.warning("llm.retry error=%s attempt=%s", type(exc).__name__, attempt + 1)
                    time.sleep(self.backoff * (2 ** attempt))
                    continue
                self._fail(exc)
            except httpx.HTTPStatusError as exc:
                self._fail(exc, f"HTTP {exc.response.status_code}")
            except (KeyError, IndexError, ValueError, TypeError) as exc:
                self._fail(exc, "malformed provider response")
        else:  # pragma: no cover - loop always breaks or raises
            self._fail(last_exc or RuntimeError("unknown"))
        latency = (time.perf_counter() - start) * 1000
        self._last_state = ("Healthy", f"Last call succeeded ({latency:.0f} ms)")
        log.info("llm.call model=%s latency_ms=%.0f attempts=%s", self.model, latency, attempt + 1)
        return LLMResponse(text, data.get("model", self.model), self.name, latency, data.get("usage") or {})

    def _fail(self, exc: Exception, detail: str | None = None):
        detail = detail or type(exc).__name__
        self._last_state = ("Error", f"Unavailable: {detail}")
        log.warning("llm.error detail=%s", detail)
        raise LLMProviderError(f"LLM call failed: {detail}") from exc


def build_provider(provider: str, base_url: str, api_key: str, model: str, timeout: float = 60.0,
                   max_retries: int = 2, max_tokens: int = 1024, seed: int | None = None, json_mode: bool = True,
                   temperature: float = 0.0):
    provider = (provider or "").strip().lower()
    if provider == "openai_compatible":
        if not (base_url and model):
            return DisabledProvider("openai_compatible selected but AEGIS_LLM_BASE_URL / AEGIS_LLM_MODEL missing.")
        return OpenAICompatibleProvider(base_url, api_key, model, timeout, max_retries=max_retries,
                                        max_tokens=max_tokens, seed=seed, json_mode=json_mode,
                                        temperature=temperature)
    if provider == "disabled":
        return DisabledProvider("LLM provider intentionally disabled (AEGIS_LLM_PROVIDER=disabled).", "Disabled")
    if provider == "":
        return DisabledProvider()
    return DisabledProvider(f"Unknown LLM provider '{provider}'.")


AVAILABILITY = {"Disabled": "disabled", "Not Configured": "disabled", "Not Tested": "configured",
                "Healthy": "available", "Error": "unavailable"}
