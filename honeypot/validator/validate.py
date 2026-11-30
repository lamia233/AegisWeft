from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from honeypot.schemas.cowrie import CowrieRawEvent


@dataclass
class ValidationIssue:
    index: int
    message: str


def validate_cowrie_event(record: Any, index: int = 0) -> CowrieRawEvent | ValidationIssue:
    if not isinstance(record, dict):
        return ValidationIssue(index, "event must be a JSON object")
    try:
        return CowrieRawEvent.model_validate(record)
    except ValidationError as exc:
        first = exc.errors()[0]
        loc = ".".join(str(p) for p in first.get("loc", ()))
        return ValidationIssue(index, f"{loc or 'event'}: {first.get('msg')}")
