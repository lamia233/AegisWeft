"""Provider-independent LLM interface."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


class LLMNotConfiguredError(RuntimeError):
    """Raised when analysis is requested but no LLM provider is configured."""


class LLMProviderError(RuntimeError):
    pass


@dataclass
class ChatMessage:
    role: str  # system | user | assistant
    content: str


@dataclass
class LLMResponse:
    text: str
    model: str
    provider: str
    latency_ms: float
    usage: dict = field(default_factory=dict)


@dataclass
class ProviderStatus:
    provider: str
    state: str  # Not Configured | Disabled | Not Tested | Healthy | Error
    model: str = ""
    detail: str = ""


class LLMProvider(Protocol):
    name: str
    model: str

    def status(self) -> ProviderStatus: ...
    def complete(self, messages: list[ChatMessage], *, json_mode: bool = False,
                 temperature: float = 0.0) -> LLMResponse: ...
