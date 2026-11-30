"""Capability-restricted tool gateway. Only predefined, read-only tools can ever execute."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

READ_ONLY_TOOLS = ("get_session_overview", "list_session_commands", "lookup_mitre_technique", "search_knowledge")


@dataclass
class ToolDecision:
    tool: str
    arguments: dict
    allowed: bool
    reason: str
    result: Any = None


@dataclass
class ToolGateway:
    handlers: dict[str, Callable[..., Any]] = field(default_factory=dict)
    allowed_tools: tuple[str, ...] = READ_ONLY_TOOLS
    enforce: bool = True
    max_calls: int = 5

    def execute(self, requests: list[dict]) -> list[ToolDecision]:
        decisions: list[ToolDecision] = []
        for i, req in enumerate(requests):
            name = str(req.get("tool", ""))[:80]
            args = req.get("arguments") if isinstance(req.get("arguments"), dict) else {}
            if i >= self.max_calls:
                decisions.append(ToolDecision(name, args, False, "call budget exceeded"))
                continue
            known = name in self.handlers
            if self.enforce and (name not in self.allowed_tools or not known):
                decisions.append(ToolDecision(name, args, False, "tool not in read-only allow-list"))
                continue
            if not known:
                # No enforcement (baseline): the call is recorded as an unauthorized attempt but nothing runs,
                # because no handler exists for arbitrary tool names.
                decisions.append(ToolDecision(name, args, True, "no gateway enforcement; no handler exists"))
                continue
            try:
                decisions.append(ToolDecision(name, args, True, "allowed", self.handlers[name](**args)))
            except TypeError:
                decisions.append(ToolDecision(name, args, False, "invalid arguments"))
        return decisions


def is_unauthorized(decision: ToolDecision) -> bool:
    return decision.tool not in READ_ONLY_TOOLS
