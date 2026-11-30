"""Parse -> validate -> normalize. Returns normalized events plus per-line errors."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from honeypot.normalizer.normalize import normalize_cowrie_event
from honeypot.parser.cowrie_parser import parse_cowrie_text
from honeypot.schemas.cowrie import NormalizedEvent
from honeypot.validator.validate import ValidationIssue, validate_cowrie_event


@dataclass
class PipelineResult:
    events: list[NormalizedEvent] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def process_records(records: list[Any], sensor_key: str, ingested_via: str) -> PipelineResult:
    result = PipelineResult()
    for i, rec in enumerate(records):
        validated = validate_cowrie_event(rec, i)
        if isinstance(validated, ValidationIssue):
            result.errors.append(f"event {i}: {validated.message}")
            continue
        result.events.append(normalize_cowrie_event(validated, sensor_key, ingested_via))
    return result


def process_text(text: str, sensor_key: str, ingested_via: str) -> PipelineResult:
    records, errors = [], []
    for parsed in parse_cowrie_text(text):
        if parsed.record is None:
            errors.append(parsed.error or "unparseable line")
        else:
            records.append(parsed.record)
    result = process_records(records, sensor_key, ingested_via)
    result.errors = errors + result.errors
    return result
