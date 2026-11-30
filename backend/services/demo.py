"""Synthetic demo data loader. Everything created here is labelled is_synthetic=True."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.core.config import PROJECT_ROOT
from backend.core.security import generate_api_key, hash_api_key
from backend.db.models import AttackSession, BenchmarkDataset, Sensor
from backend.services.analysis import run_threat_analysis
from backend.services.evaluation import import_cases
from backend.services.ingestion import ingest_events
from honeypot.pipeline import process_text
from research.benchmark.schema import parse_cases

DEMO_SENSOR = "demo-synthetic-sensor"
COWRIE_FIXTURE = PROJECT_ROOT / "honeypot" / "fixtures" / "synthetic_cowrie_sessions.jsonl"
BENCH_FIXTURE = PROJECT_ROOT / "research" / "benchmark" / "fixtures" / "dev_synthetic.jsonl"


def load_demo(db: Session, workspace_id, user_id) -> dict:
    sensor = db.scalar(select(Sensor).where(Sensor.workspace_id == workspace_id, Sensor.name == DEMO_SENSOR))
    if sensor is None:
        key = generate_api_key()
        sensor = Sensor(workspace_id=workspace_id, name=DEMO_SENSOR, sensor_type="cowrie", is_synthetic=True,
                        description="SYNTHETIC demo sensor. Events are fabricated fixtures, not real attacks.",
                        ingest_key_hash=hash_api_key(key), ingest_key_prefix=key[:10])
        db.add(sensor)
        db.flush()
    result = process_text(Path(COWRIE_FIXTURE).read_text(encoding="utf-8"), str(sensor.id), "demo-loader")
    report = ingest_events(db, sensor, result.events, result.errors)
    db.flush()
    for s in db.scalars(select(AttackSession).where(AttackSession.sensor_id == sensor.id)):
        run_threat_analysis(db, s, user_id)
    ds = db.scalar(select(BenchmarkDataset).where(BenchmarkDataset.workspace_id == workspace_id,
                                                  BenchmarkDataset.name == "dev-synthetic"))
    bench = {"imported": 0}
    if ds is None:
        ds = BenchmarkDataset(workspace_id=workspace_id, name="dev-synthetic", version="0.1",
                              description="SYNTHETIC developer test cases. Not validated research data.")
        db.add(ds)
        db.flush()
        cases, _ = parse_cases(Path(BENCH_FIXTURE).read_text(encoding="utf-8"), "jsonl")
        bench = import_cases(db, ds, cases)
    return {"events": report.to_dict(), "benchmark": bench}


def remove_demo(db: Session, workspace_id) -> dict:
    n = 0
    for s in db.scalars(select(Sensor).where(Sensor.workspace_id == workspace_id, Sensor.is_synthetic.is_(True))):
        db.delete(s)
        n += 1
    return {"removed_sensors": n}
