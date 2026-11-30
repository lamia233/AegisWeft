"""Collector utilities for a future isolated Cowrie sensor host.

`CowrieFileTailer` reads new lines from cowrie.json using a persisted byte offset.
`IngestForwarder` posts batches to the AegisWeft ingestion API with exponential-backoff retries.
Neither executes attacker-supplied content.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path

import httpx


class CowrieFileTailer:
    def __init__(self, log_path: Path, state_path: Path):
        self.log_path, self.state_path = Path(log_path), Path(state_path)

    def _offset(self) -> int:
        try:
            return int(json.loads(self.state_path.read_text())["offset"])
        except (FileNotFoundError, KeyError, ValueError):
            return 0

    def read_new_lines(self, max_lines: int = 500) -> tuple[list[str], int]:
        offset = self._offset()
        if not self.log_path.exists():
            return [], offset
        if self.log_path.stat().st_size < offset:  # rotated
            offset = 0
        lines: list[str] = []
        with self.log_path.open("rb") as fh:
            fh.seek(offset)
            while len(lines) < max_lines:
                line = fh.readline()
                if not line or not line.endswith(b"\n"):
                    break
                offset = fh.tell()
                if line.strip():
                    lines.append(line.decode("utf-8", errors="replace"))
        return lines, offset

    def commit(self, offset: int) -> None:
        self.state_path.write_text(json.dumps({"offset": offset}))


class IngestForwarder:
    def __init__(self, api_url: str, sensor_key: str, max_retries: int = 5,
                 client: httpx.Client | None = None, sleep: Callable[[float], None] = time.sleep):
        self.api_url = api_url.rstrip("/") + "/api/v1/ingest/cowrie"
        self.sensor_key, self.max_retries = sensor_key, max_retries
        self.client = client or httpx.Client(timeout=30)
        self.sleep = sleep

    def send(self, lines: list[str]) -> dict:
        events = [json.loads(line) for line in lines]
        delay = 1.0
        for attempt in range(self.max_retries + 1):
            try:
                resp = self.client.post(self.api_url, json={"events": events},
                                        headers={"X-Sensor-Key": self.sensor_key})
                if resp.status_code < 500 and resp.status_code != 429:
                    resp.raise_for_status()
                    return resp.json()
            except httpx.TransportError:
                pass
            if attempt < self.max_retries:
                self.sleep(delay)
                delay = min(delay * 2, 60)
        raise RuntimeError("ingestion failed after retries")
