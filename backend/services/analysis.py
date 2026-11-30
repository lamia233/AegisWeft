"""Threat analysis orchestration: rule baseline, MITRE candidates, optional ML inference, LLM analysis."""

from __future__ import annotations

import uuid
from functools import lru_cache

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.db.base import utcnow
from backend.db.models import AnalysisRun, AttackSession, Event, MitreMatch, ModelVersion, Prediction
from intelligence.mitre.catalog import TechniqueCatalog, load_catalog
from intelligence.ml.inference.predictor import CommandClassifier
from intelligence.threat.analyzer import RISK_METHOD, EvidenceEvent, analyze_session


@lru_cache
def get_catalog() -> TechniqueCatalog:
    return load_catalog(get_settings().mitre_stix_path)


def session_events(db: Session, session: AttackSession) -> list[Event]:
    return list(db.scalars(select(Event).where(Event.session_id == session.id).order_by(Event.occurred_at)))


def active_model(db: Session) -> ModelVersion | None:
    return db.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)).limit(1))


def run_threat_analysis(db: Session, session: AttackSession, user_id: uuid.UUID | None) -> AnalysisRun:
    events = session_events(db, session)
    ev = [EvidenceEvent(str(e.id), e.event_type, e.occurred_at.isoformat(), e.command, e.username, e.url, e.sha256)
          for e in events]
    catalog = get_catalog()
    result = analyze_session(ev, catalog)
    run = AnalysisRun(workspace_id=session.workspace_id, session_id=session.id, run_type="threat_rules",
                      method=f"rules+{RISK_METHOD}", status="completed", created_by=user_id,
                      result={"observed": result.observed, "inferred": result.inferred, "risk": result.risk,
                              "command_classifications": result.command_classifications,
                              "catalog_source": catalog.source}, completed_at=utcnow())
    db.add(run)
    db.flush()
    # Replace previous rule-based matches for this session (latest analysis is authoritative).
    old_runs = select(AnalysisRun.id).where(AnalysisRun.session_id == session.id, AnalysisRun.id != run.id,
                                            AnalysisRun.run_type == "threat_rules")
    db.execute(delete(MitreMatch).where(MitreMatch.analysis_run_id.in_(old_runs)))
    for cand in result.mitre_candidates:
        first_event = cand["event_ids"][0] if cand["event_ids"] else None
        db.add(MitreMatch(workspace_id=session.workspace_id, analysis_run_id=run.id, session_id=session.id,
                          event_id=uuid.UUID(first_event) if first_event else None,
                          technique_id=cand["technique_id"], technique_name=cand["technique_name"],
                          tactic=cand["tactic"], rule_id=cand["rule_id"], confidence="candidate",
                          catalog_source=cand["catalog_source"],
                          evidence={"event_ids": cand["event_ids"], "rule_description": cand["rule_description"]}))
    for c in result.command_classifications:
        db.add(Prediction(workspace_id=session.workspace_id, analysis_run_id=run.id, session_id=session.id,
                          event_id=uuid.UUID(c["event_id"]), target="command_category",
                          label=",".join(c["categories"]), score=None, method="rules-v1",
                          explanation={"rules": c["rules"]}))
    mv = active_model(db)
    if mv:
        clf = CommandClassifier(mv.artifact_path)
        cmds = [c for c in result.command_classifications if c["command"]]
        if clf.status.status == "TRAINED" and cmds:
            for c, p in zip(cmds, clf.predict([c["command"] for c in cmds]), strict=True):
                db.add(Prediction(workspace_id=session.workspace_id, analysis_run_id=run.id,
                                  session_id=session.id, event_id=uuid.UUID(c["event_id"]),
                                  target="command_category", label=p["label"], score=p["score"],
                                  method=f"ml:{mv.name}", model_version_id=mv.id, explanation={}))
    session.risk_score = result.risk["score"]
    session.risk_level = result.risk["level"]
    session.risk_method = RISK_METHOD
    return run
