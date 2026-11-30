from __future__ import annotations

import json
import re

from pydantic import BaseModel, ValidationError

_FENCE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


class StructuredOutputError(ValueError):
    pass


def extract_json(text: str) -> dict:
    m = _FENCE.search(text)
    candidate = m.group(1) if m else text
    start, end = candidate.find("{"), candidate.rfind("}")
    if start < 0 or end <= start:
        raise StructuredOutputError("no JSON object in model output")
    try:
        obj = json.loads(candidate[start : end + 1])
    except json.JSONDecodeError as exc:
        raise StructuredOutputError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(obj, dict):
        raise StructuredOutputError("model output JSON must be an object")
    return obj


def parse_structured[T: BaseModel](text: str, schema: type[T]) -> T:
    try:
        return schema.model_validate(extract_json(text))
    except ValidationError as exc:
        raise StructuredOutputError(f"schema validation failed: {exc.error_count()} error(s)") from exc
