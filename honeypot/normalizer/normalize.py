"""Normalize validated Cowrie events: UTC timestamps, event types, provenance and fingerprints."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC
from typing import Any

from honeypot.schemas.cowrie import (
    ATTACKER_CONTROLLED_FIELDS,
    COWRIE_EVENT_MAP,
    CowrieRawEvent,
    NormalizedEvent,
)

NORMALIZER_VERSION = "cowrie-normalizer/1"
SYNTHETIC_MARKER = "aegis_synthetic"


def fingerprint_event(raw: dict[str, Any], sensor_key: str) -> str:
    """Deterministic fingerprint of the canonical raw event, scoped to a sensor (idempotent ingestion)."""
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(f"{sensor_key}|{canonical}".encode()).hexdigest()


def normalize_cowrie_event(event: CowrieRawEvent, sensor_key: str, ingested_via: str) -> NormalizedEvent:
    raw = event.model_dump(mode="json", exclude_none=True)
    ts = event.timestamp if event.timestamp.tzinfo else event.timestamp.replace(tzinfo=UTC)
    ts = ts.astimezone(UTC)
    present_untrusted = [f for f in ATTACKER_CONTROLLED_FIELDS if raw.get(f) not in (None, "")]
    provenance = {
        "source": "cowrie",
        "source_eventid": event.eventid,
        "source_sensor": event.sensor,
        "ingested_via": ingested_via,
        "normalizer": NORMALIZER_VERSION,
        "trust_level": "untrusted",
        "fields": {f: {"origin": "attacker", "trust": "untrusted"} for f in present_untrusted},
    }
    sha = event.shasum.lower() if event.shasum and len(event.shasum) == 64 else None
    return NormalizedEvent(
        event_type=COWRIE_EVENT_MAP.get(event.eventid, "other"),
        source_eventid=event.eventid,
        occurred_at=ts,
        session_ref=event.session,
        src_ip=event.src_ip,
        src_port=event.src_port,
        dst_port=event.dst_port,
        protocol=event.protocol,
        username=event.username,
        password=event.password,
        command=event.input,
        url=event.url,
        sha256=sha,
        filename=event.outfile or event.filename,
        client_version=event.version,
        message=event.message,
        fingerprint=fingerprint_event(raw, sensor_key),
        is_synthetic=bool(raw.get(SYNTHETIC_MARKER, False)),
        raw=raw,
        provenance=provenance,
    )
