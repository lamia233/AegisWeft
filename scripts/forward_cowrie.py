"""Tail a Cowrie JSON log and forward new events to the AegisWeft ingestion API.

Run this next to an isolated Cowrie sensor. It only reads the log file and POSTs JSON; it never executes content.
Usage: python scripts/forward_cowrie.py --log /cowrie/var/log/cowrie/cowrie.json \
           --api http://127.0.0.1:8000 --key <sensor ingest key>
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from honeypot.collector.file_collector import CowrieFileTailer, IngestForwarder  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--api", default="http://127.0.0.1:8000")
    ap.add_argument("--key", default=os.environ.get("AEGIS_SENSOR_KEY"))
    ap.add_argument("--state", default="var/forwarder_offset.json")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--once", action="store_true")
    a = ap.parse_args()
    if not a.key:
        sys.exit("Provide --key or AEGIS_SENSOR_KEY")
    tailer = CowrieFileTailer(Path(a.log), Path(a.state))
    fwd = IngestForwarder(a.api.rstrip("/") + "/api/v1/ingest/cowrie", a.key)
    while True:
        lines, offset = tailer.read_new_lines()
        if lines:
            print(fwd.send(lines))
            tailer.commit(offset)
        if a.once:
            break
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
