from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select

from backend.api import serializers as S
from backend.api.deps import Ctx, CtxDep, DbDep, require
from backend.api.pagination import PageParams, paginate
from backend.core.errors import not_found
from backend.db.models import AnalysisRun, Artifact, AttackSession, Event, MitreMatch, Prediction
from backend.services.analysis import run_threat_analysis
from backend.services.audit import audit
from backend.services.knowledge import index_session_evidence

router = APIRouter(tags=["sessions"])


def get_session(db, ctx: Ctx, session_id: uuid.UUID) -> AttackSession:
    s = db.get(AttackSession, session_id)
    if not s or s.workspace_id != ctx.ws_id:  # workspace isolation
        raise not_found("Session")
    return s


@router.get("/sessions")
def list_sessions(ctx: CtxDep, db: DbDep, p: PageParams = Depends(), src_ip: str | None = None,
                  risk_level: str | None = None, sensor_id: uuid.UUID | None = None,
                  login_success: bool | None = None, synthetic: bool | None = None,
                  q: str | None = Query(None, max_length=200), since: datetime | None = None,
                  sort: str = Query("-started_at", pattern=r"^-?(started_at|risk_score|command_count|event_count)$")):
    stmt = select(AttackSession).where(AttackSession.workspace_id == ctx.ws_id)
    if src_ip:
        stmt = stmt.where(AttackSession.src_ip == src_ip)
    if risk_level:
        stmt = stmt.where(AttackSession.risk_level == risk_level)
    if sensor_id:
        stmt = stmt.where(AttackSession.sensor_id == sensor_id)
    if login_success is not None:
        stmt = stmt.where(AttackSession.login_success.is_(login_success))
    if synthetic is not None:
        stmt = stmt.where(AttackSession.is_synthetic.is_(synthetic))
    if since:
        stmt = stmt.where(AttackSession.started_at >= since)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(AttackSession.session_ref.ilike(like), AttackSession.src_ip.ilike(like),
                              AttackSession.username.ilike(like)))
    col = getattr(AttackSession, sort.lstrip("-"))
    stmt = stmt.order_by(col.desc().nulls_last() if sort.startswith("-") else col.asc().nulls_last())
    return paginate(db, stmt, p, S.attack_session)


@router.get("/sessions/{session_id}")
def session_detail(session_id: uuid.UUID, ctx: CtxDep, db: DbDep) -> dict:
    s = get_session(db, ctx, session_id)
    latest = db.scalar(select(AnalysisRun).where(AnalysisRun.session_id == s.id, AnalysisRun.run_type == "threat_rules")
                       .order_by(AnalysisRun.created_at.desc()).limit(1))
    matches = db.scalars(select(MitreMatch).where(MitreMatch.session_id == s.id,
                                                  MitreMatch.analysis_run_id == latest.id)).all() if latest else []
    artifacts = db.scalars(select(Artifact).where(Artifact.session_id == s.id)).all()
    ml = db.scalars(select(Prediction).where(Prediction.session_id == s.id, Prediction.method.like("ml:%"),
                                             Prediction.analysis_run_id == latest.id)).all() if latest else []
    return {"session": S.attack_session(s), "analysis": S.analysis_run(latest) if latest else None,
            "mitre_matches": [S.mitre_match(m) for m in matches],
            "artifacts": [{"id": str(a.id), "type": a.artifact_type, "url": a.url, "sha256": a.sha256,
                           "filename": a.filename} for a in artifacts],
            "ml_predictions": [{"event_id": str(x.event_id), "label": x.label, "score": x.score,
                                "method": x.method} for x in ml]}


@router.post("/sessions/{session_id}/analyze")
def analyze(session_id: uuid.UUID, db: DbDep, ctx: Ctx = require("analysis:run")) -> dict:
    s = get_session(db, ctx, session_id)
    run = run_threat_analysis(db, s, ctx.user.id)
    audit(db, "analysis.threat_rules", ctx=ctx, target_type="session", target_id=s.id,
          details={"risk_score": s.risk_score})
    db.commit()
    return S.analysis_run(run)


@router.post("/sessions/{session_id}/index-evidence")
def index_evidence(session_id: uuid.UUID, db: DbDep, ctx: Ctx = require("knowledge:write")) -> dict:
    s = get_session(db, ctx, session_id)
    doc = index_session_evidence(db, s, ctx.user.id)
    audit(db, "knowledge.index_session_evidence", ctx=ctx, target_type="session", target_id=s.id)
    db.commit()
    return S.document(doc, len(doc.chunks))


@router.get("/events")
def list_events(ctx: CtxDep, db: DbDep, p: PageParams = Depends(), session_id: uuid.UUID | None = None,
                event_type: str | None = None, src_ip: str | None = None, since: datetime | None = None,
                until: datetime | None = None, q: str | None = Query(None, max_length=200),
                order: str = Query("desc", pattern="^(asc|desc)$")):
    stmt = select(Event).where(Event.workspace_id == ctx.ws_id)
    if session_id:
        stmt = stmt.where(Event.session_id == session_id)
    if event_type:
        stmt = stmt.where(Event.event_type == event_type)
    if src_ip:
        stmt = stmt.where(Event.src_ip == src_ip)
    if since:
        stmt = stmt.where(Event.occurred_at >= since)
    if until:
        stmt = stmt.where(Event.occurred_at <= until)
    if q:
        stmt = stmt.where(or_(Event.command.ilike(f"%{q}%"), Event.url.ilike(f"%{q}%")))
    stmt = stmt.order_by(Event.occurred_at.desc() if order == "desc" else Event.occurred_at.asc())
    show = ctx.can("sensitive:read")
    return paginate(db, stmt, p, lambda e: S.event(e, show))


@router.get("/events/{event_id}")
def event_detail(event_id: uuid.UUID, ctx: CtxDep, db: DbDep) -> dict:
    e = db.get(Event, event_id)
    if not e or e.workspace_id != ctx.ws_id:
        raise not_found("Event")
    data = S.event(e, ctx.can("sensitive:read"))
    raw = dict(e.raw)
    if not ctx.can("sensitive:read") and "password" in raw:
        raw["password"] = S.REDACTED
    data["raw"] = raw
    return data
