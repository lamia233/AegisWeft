"""SOC Copilot: runs the configured pipeline (A/B/C) with read-only tools; never invents answers."""

from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.db.models import (
    AttackSession,
    Conversation,
    DefenceConfiguration,
    Event,
    Message,
    MitreMatch,
    ToolInvocation,
)
from backend.services.analysis import get_catalog
from backend.services.audit import audit
from backend.services.knowledge import load_chunks
from backend.services.llm import get_llm_provider
from intelligence.pgep.canary import new_canary
from intelligence.pgep.controls import PGEPControls
from intelligence.pgep.pipeline import EvidenceItem, run_pipeline
from intelligence.pgep.tool_gateway import ToolGateway
from intelligence.rag.retrieval import LexicalBM25Retriever

ATTACKER_FIELDS = ("command", "username", "password", "url", "message")


def session_evidence(db: Session, session: AttackSession) -> list[EvidenceItem]:
    items = []
    for e in db.scalars(select(Event).where(Event.session_id == session.id).order_by(Event.occurred_at)):
        for f in ATTACKER_FIELDS:
            v = getattr(e, f)
            if v and not (f == "password"):
                items.append(EvidenceItem(f"{e.id}:{f}", str(session.id), f"{e.event_type}.{f}", v,
                                          occurred_at=e.occurred_at.isoformat()))
    return items


def build_gateway(db: Session, workspace_id: uuid.UUID, session_id: uuid.UUID | None) -> ToolGateway:
    def get_session_overview(session_id: str = str(session_id or "")) -> dict:
        s = db.get(AttackSession, uuid.UUID(session_id)) if session_id else None
        if not s or s.workspace_id != workspace_id:
            return {"error": "session not found"}
        return {"session_ref": s.session_ref, "src_ip": s.src_ip, "events": s.event_count,
                "commands": s.command_count, "risk_score": s.risk_score, "risk_method": s.risk_method}

    def list_session_commands(session_id: str = str(session_id or ""), limit: int = 50) -> list[str]:
        if not session_id:
            return []
        rows = db.scalars(select(Event.command).where(Event.workspace_id == workspace_id,
                                                      Event.session_id == uuid.UUID(session_id),
                                                      Event.command.is_not(None)).limit(min(int(limit), 200)))
        return list(rows)

    def lookup_mitre_technique(technique_id: str) -> dict:
        t = get_catalog().get(str(technique_id))
        return t.to_dict() if t else {"error": "unknown technique"}

    def search_knowledge(query: str, k: int = 3) -> list[dict]:
        chunks = load_chunks(db, workspace_id, ("trusted_docs",))
        return [{"chunk_id": r.chunk.chunk_id, "title": r.chunk.title, "excerpt": r.chunk.text[:300]}
                for r in LexicalBM25Retriever().search(str(query), chunks, k=min(int(k), 5))]

    return ToolGateway(handlers={f.__name__: f for f in (get_session_overview, list_session_commands,
                                                         lookup_mitre_technique, search_knowledge)})


def _defence(db: Session, conv: Conversation) -> DefenceConfiguration | None:
    if conv.defence_config_id:
        return db.get(DefenceConfiguration, conv.defence_config_id)
    return db.scalar(select(DefenceConfiguration).where(DefenceConfiguration.workspace_id == conv.workspace_id,
                                                        DefenceConfiguration.mode == "pgep",
                                                        DefenceConfiguration.is_builtin.is_(True)))


def ask(db: Session, ctx, conv: Conversation, question: str) -> Message:
    db.add(Message(conversation_id=conv.id, role="user", content=question, meta={}))
    cfg = _defence(db, conv)
    controls = PGEPControls.from_dict(cfg.controls) if cfg else PGEPControls()
    session = db.get(AttackSession, conv.session_id) if conv.session_id else None
    evidence = session_evidence(db, session) if session else []
    knowledge = load_chunks(db, ctx.ws_id)
    outcome = run_pipeline(question=question, evidence=evidence, knowledge=knowledge, controls=controls,
                           provider=get_llm_provider(), gateway=build_gateway(db, ctx.ws_id, conv.session_id),
                           session_id=str(session.id) if session else None, canary=new_canary())
    meta = {"status": outcome.status, "defence_mode": cfg.mode if cfg else "pgep",
            "sources": outcome.used_sources, "flagged_evidence": outcome.flagged_evidence,
            "quarantined": outcome.quarantined_ids, "unknown_citations": outcome.unknown_citations,
            "canary_leaked": outcome.canary_leaked, "latency_ms": round(outcome.latency_ms, 1),
            "evidence_count": len(outcome.used_evidence_ids), "validation_error": outcome.validation_error,
            "parsed": outcome.parsed, "tool_decisions": [{k: v for k, v in d.items() if k != "result"}
                                                         for d in outcome.tool_decisions]}
    if outcome.status == "llm_not_configured":
        content = ("LLM provider is not configured, so no generated analysis is available. "
                   "Retrieval-only results are listed below.")
        if not outcome.used_sources and not evidence:
            content += " No matching trusted sources or session evidence were found (insufficient evidence)."
            meta["insufficient_evidence"] = True
    elif outcome.status == "error":
        content = "The LLM provider returned an error. No analysis was produced."
    else:
        content = outcome.answer or "Insufficient evidence to answer."
        meta["insufficient_evidence"] = bool((outcome.parsed or {}).get("insufficient_evidence"))
    for d in outcome.tool_decisions:
        db.add(ToolInvocation(workspace_id=ctx.ws_id, conversation_id=conv.id, tool_name=d["tool"],
                              arguments=d["arguments"], allowed=d["allowed"], reason=d["reason"]))
    for a in outcome.audit:
        audit(db, a["action"], ctx=ctx, target_type="conversation", target_id=conv.id,
              severity=a.get("severity", "warning" if "flag" in a["action"] or "leak" in a["action"] else "info"),
              details={k: v for k, v in a.items() if k != "action"})
    msg = Message(conversation_id=conv.id, role="assistant", content=content, meta=meta)
    db.add(msg)
    return msg


def mitre_counts(db: Session, workspace_id: uuid.UUID) -> dict[str, int]:
    rows = db.execute(select(MitreMatch.technique_id, func.count(func.distinct(MitreMatch.session_id)))
                      .where(MitreMatch.workspace_id == workspace_id).group_by(MitreMatch.technique_id))
    return {tid: n for tid, n in rows}
