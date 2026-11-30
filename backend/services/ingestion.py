"""Idempotent ingestion of normalized honeypot events into sessions/events/artifacts."""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.db.models import Artifact, AttackSession, Event, Sensor
from honeypot.schemas.cowrie import NormalizedEvent


@dataclass
class IngestReport:
    received: int = 0
    inserted: int = 0
    duplicates: int = 0
    rejected: int = 0
    errors: list[str] = field(default_factory=list)
    session_ids: set[str] = field(default_factory=set)

    def to_dict(self) -> dict:
        return {"received": self.received, "inserted": self.inserted, "duplicates": self.duplicates,
                "rejected": self.rejected, "errors": self.errors[:50], "sessions_touched": len(self.session_ids)}


def ingest_events(db: Session, sensor: Sensor, events: list[NormalizedEvent], errors: list[str]) -> IngestReport:
    report = IngestReport(received=len(events) + len(errors), rejected=len(errors), errors=list(errors))
    if not events:
        return report
    fps = [e.fingerprint for e in events]
    existing = set(db.scalars(select(Event.fingerprint).where(
        Event.workspace_id == sensor.workspace_id, Event.fingerprint.in_(fps))))
    sessions: dict[str, AttackSession] = {}
    latest = sensor.last_event_at
    for ev in sorted(events, key=lambda e: e.occurred_at):
        if ev.fingerprint in existing:
            report.duplicates += 1
            continue
        existing.add(ev.fingerprint)
        sess = sessions.get(ev.session_ref)
        if sess is None:
            sess = db.scalar(select(AttackSession).where(AttackSession.sensor_id == sensor.id,
                                                         AttackSession.session_ref == ev.session_ref))
            if sess is None:
                sess = AttackSession(workspace_id=sensor.workspace_id, sensor_id=sensor.id,
                                     session_ref=ev.session_ref, is_synthetic=sensor.is_synthetic or ev.is_synthetic,
                                     login_attempts=0, command_count=0, event_count=0, login_success=False)
                db.add(sess)
                db.flush()
            sessions[ev.session_ref] = sess
        _apply_to_session(sess, ev)
        row = Event(workspace_id=sensor.workspace_id, sensor_id=sensor.id, session_id=sess.id,
                    event_type=ev.event_type, source_eventid=ev.source_eventid, occurred_at=ev.occurred_at,
                    src_ip=ev.src_ip, username=ev.username, password=ev.password, command=ev.command, url=ev.url,
                    sha256=ev.sha256, message=ev.message, fingerprint=ev.fingerprint, raw=ev.raw,
                    provenance=ev.provenance, trust_level="untrusted",
                    is_synthetic=sensor.is_synthetic or ev.is_synthetic)
        db.add(row)
        if ev.event_type in ("file_download", "file_upload") and (ev.url or ev.sha256 or ev.filename):
            db.flush()
            db.add(Artifact(workspace_id=sensor.workspace_id, session_id=sess.id, event_id=row.id,
                            artifact_type="download" if ev.event_type == "file_download" else "upload",
                            url=ev.url, sha256=ev.sha256, filename=ev.filename))
        report.inserted += 1
        report.session_ids.add(str(sess.id))
        if latest is None or ev.occurred_at > latest:
            latest = ev.occurred_at
    sensor.last_event_at = latest
    return report


def _apply_to_session(sess: AttackSession, ev: NormalizedEvent) -> None:
    sess.event_count = (sess.event_count or 0) + 1
    if sess.started_at is None or ev.occurred_at < sess.started_at:
        sess.started_at = ev.occurred_at
    if sess.ended_at is None or ev.occurred_at > sess.ended_at:
        sess.ended_at = ev.occurred_at
    sess.src_ip = sess.src_ip or ev.src_ip
    sess.src_port = sess.src_port or ev.src_port
    sess.dst_port = sess.dst_port or ev.dst_port
    sess.protocol = sess.protocol or ev.protocol
    if ev.event_type == "client_version" and ev.client_version:
        sess.client_version = ev.client_version[:300]
    elif ev.event_type in ("login_success", "login_failed"):
        sess.login_attempts = (sess.login_attempts or 0) + 1
        if ev.event_type == "login_success":
            sess.login_success = True
            sess.username = ev.username
    elif ev.event_type in ("command_input", "command_failed"):
        sess.command_count = (sess.command_count or 0) + 1
