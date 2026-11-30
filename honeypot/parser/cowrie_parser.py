"""Parse Cowrie JSON logs (JSON Lines, or a JSON array) without executing anything."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any


@dataclass
class ParsedLine:
    index: int
    record: dict[str, Any] | None
    error: str | None = None


def parse_cowrie_text(text: str) -> Iterator[ParsedLine]:
    stripped = text.lstrip()
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            yield ParsedLine(0, None, f"invalid JSON array: {exc.msg}")
            return
        for i, item in enumerate(data):
            yield ParsedLine(i, item if isinstance(item, dict) else None,
                             None if isinstance(item, dict) else "event must be a JSON object")
        return
    for i, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            yield ParsedLine(i, None, f"line {i + 1}: invalid JSON ({exc.msg})")
            continue
        if not isinstance(obj, dict):
            yield ParsedLine(i, None, f"line {i + 1}: event must be a JSON object")
            continue
        yield ParsedLine(i, obj)
