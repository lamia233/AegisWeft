from __future__ import annotations

from collections import Counter

from fastapi import APIRouter
from pydantic import BaseModel, Field
from sqlalchemy import select

from backend.api.deps import CtxDep, DbDep
from backend.db.models import AnalysisRun, AttackSession
from backend.services.analysis import get_catalog
from backend.services.copilot import mitre_counts
from backend.services.dashboard import stats
from intelligence.threat.rules import RULES, classify_command

router = APIRouter(tags=["intelligence"])


class ClassifyIn(BaseModel):
    command: str = Field(min_length=1, max_length=5000)


@router.get("/dashboard/stats")
def dashboard_stats(ctx: CtxDep, db: DbDep) -> dict:
    return stats(db, ctx.ws_id)


@router.get("/intel/summary")
def intel_summary(ctx: CtxDep, db: DbDep) -> dict:
    runs = db.scalars(select(AnalysisRun).where(AnalysisRun.workspace_id == ctx.ws_id,
                                                AnalysisRun.run_type == "threat_rules")
                      .order_by(AnalysisRun.created_at.desc()).limit(2000)).all()
    latest: dict = {}
    for r in runs:
        latest.setdefault(r.session_id, r)
    cats, profiles = Counter(), Counter()
    for r in latest.values():
        cats.update((r.result.get("inferred") or {}).get("behaviour_categories", {}))
        profiles.update((r.result.get("inferred") or {}).get("profile", {}).get("labels", []))
    scores = [s for s in db.scalars(select(AttackSession.risk_score).where(
        AttackSession.workspace_id == ctx.ws_id, AttackSession.risk_score.is_not(None)))]
    buckets = Counter(min(int(s // 10) * 10, 90) for s in scores)
    return {"analysed_sessions": len(latest), "behaviour_categories": dict(cats), "profiles": dict(profiles),
            "risk_histogram": [{"bucket": f"{b}-{b + 9}", "count": buckets.get(b, 0)} for b in range(0, 100, 10)],
            "risk_method": "heuristic-v1 (rule-based, not a calibrated probability)"}


@router.get("/intel/rules")
def list_rules(ctx: CtxDep) -> list[dict]:
    return [{"rule_id": r.rule_id, "category": r.category, "pattern": r.pattern.pattern,
             "techniques": list(r.techniques), "weight": r.weight, "description": r.description} for r in RULES]


@router.post("/intel/classify")
def classify(body: ClassifyIn, ctx: CtxDep) -> dict:
    c = classify_command(body.command)
    return {"command": c.command, "categories": c.categories, "rules": c.matched_rules, "techniques": c.techniques}


@router.get("/mitre/techniques")
def techniques(ctx: CtxDep, db: DbDep) -> dict:
    cat = get_catalog()
    counts = mitre_counts(db, ctx.ws_id)
    return {"catalog_source": cat.source,
            "techniques": [{**t.to_dict(), "session_count": counts.get(t.technique_id, 0)} for t in cat.all()]}
