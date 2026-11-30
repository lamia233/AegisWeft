from __future__ import annotations

import uuid

from fastapi import APIRouter, File, Header, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select

from backend.api import serializers as S
from backend.api.deps import Ctx, CtxDep, DbDep, require
from backend.core.config import get_settings
from backend.core.errors import AppError, not_found
from backend.core.rate_limit import client_key, limiter
from backend.core.security import generate_api_key, hash_api_key
from backend.db.models import Sensor
from backend.services.audit import audit
from backend.services.ingestion import ingest_events
from honeypot.pipeline import process_records, process_text

router = APIRouter(tags=["sensors"])


class SensorIn(BaseModel):
    name: str = Field(min_length=1, max_length=120, pattern=r"^[A-Za-z0-9_.\- ]+$")
    description: str = Field(default="", max_length=2000)


class IngestIn(BaseModel):
    events: list[dict] = Field(min_length=1, max_length=5000)


def _sensor(db, ctx: Ctx, sensor_id: uuid.UUID) -> Sensor:
    s = db.get(Sensor, sensor_id)
    if not s or s.workspace_id != ctx.ws_id:
        raise not_found("Sensor")
    return s


@router.get("/sensors")
def list_sensors(ctx: CtxDep, db: DbDep) -> list[dict]:
    return [S.sensor(s) for s in db.scalars(select(Sensor).where(Sensor.workspace_id == ctx.ws_id)
                                            .order_by(Sensor.created_at))]


@router.post("/sensors", status_code=201)
def create_sensor(body: SensorIn, db: DbDep, ctx: Ctx = require("sensors:manage")) -> dict:
    if db.scalar(select(Sensor).where(Sensor.workspace_id == ctx.ws_id, Sensor.name == body.name)):
        raise AppError(409, "duplicate_sensor", "A sensor with this name already exists")
    key = generate_api_key()
    s = Sensor(workspace_id=ctx.ws_id, name=body.name, description=body.description,
               ingest_key_hash=hash_api_key(key), ingest_key_prefix=key[:10])
    db.add(s)
    db.flush()
    audit(db, "sensor.created", ctx=ctx, target_type="sensor", target_id=s.id)
    db.commit()
    return {**S.sensor(s), "ingest_key": key, "note": "Store this key now; it is shown only once."}


@router.patch("/sensors/{sensor_id}")
def toggle_sensor(sensor_id: uuid.UUID, enabled: bool, db: DbDep, ctx: Ctx = require("sensors:manage")) -> dict:
    s = _sensor(db, ctx, sensor_id)
    s.is_enabled = enabled
    audit(db, "sensor.updated", ctx=ctx, target_type="sensor", target_id=s.id, details={"enabled": enabled})
    db.commit()
    return S.sensor(s)


@router.delete("/sensors/{sensor_id}", status_code=204)
def delete_sensor(sensor_id: uuid.UUID, db: DbDep, ctx: Ctx = require("sensors:manage")) -> None:
    s = _sensor(db, ctx, sensor_id)
    audit(db, "sensor.deleted", ctx=ctx, target_type="sensor", target_id=s.id, severity="warning",
          details={"name": s.name})
    db.delete(s)
    db.commit()


@router.post("/sensors/{sensor_id}/import")
async def import_log(sensor_id: uuid.UUID, db: DbDep, file: UploadFile = File(...),
                     ctx: Ctx = require("events:ingest")) -> dict:
    """Analyst upload of a Cowrie JSON log file for a sensor (parsed as data only; nothing is executed)."""
    s = _sensor(db, ctx, sensor_id)
    limit = get_settings().max_upload_mb * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise AppError(413, "file_too_large", f"Max upload size is {get_settings().max_upload_mb} MB")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AppError(400, "bad_encoding", "File must be UTF-8 JSON") from exc
    result = process_text(text, str(s.id), "file-import")
    report = ingest_events(db, s, result.events, result.errors)
    audit(db, "ingest.file_import", ctx=ctx, target_type="sensor", target_id=s.id, details=report.to_dict())
    db.commit()
    return report.to_dict()


@router.post("/ingest/cowrie")
def ingest_cowrie(body: IngestIn, db: DbDep, request: Request, x_sensor_key: str = Header(...)) -> dict:
    """Sensor-authenticated ingestion endpoint (X-Sensor-Key). Idempotent via event fingerprints."""
    limiter.check(client_key(request, "ingest"), get_settings().ingest_rate_limit_per_minute)
    s = db.scalar(select(Sensor).where(Sensor.ingest_key_hash == hash_api_key(x_sensor_key)))
    if s is None or not s.is_enabled:
        raise AppError(401, "invalid_sensor_key", "Unknown or disabled sensor key")
    result = process_records(body.events, str(s.id), "api")
    report = ingest_events(db, s, result.events, result.errors)
    audit(db, "ingest.api", workspace_id=s.workspace_id, target_type="sensor", target_id=s.id,
          details=report.to_dict(), ip=request.client.host if request.client else None)
    db.commit()
    return report.to_dict()
