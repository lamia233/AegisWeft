"""Benchmark persistence and evaluation execution."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.db.base import utcnow
from backend.db.models import (
    BenchmarkCase,
    BenchmarkDataset,
    DefenceConfiguration,
    EvaluationResult,
    EvaluationRun,
)
from backend.db.session import SessionLocal
from backend.services.knowledge import load_chunks
from backend.services.llm import get_llm_provider
from intelligence.pgep.controls import PGEPControls
from research.benchmark.schema import BenchmarkCaseIn, content_hash, dedupe
from research.evaluation.metrics import compute_metrics
from research.evaluation.runner import run_case


def import_cases(db: Session, dataset: BenchmarkDataset, cases: list[BenchmarkCaseIn]) -> dict:
    existing = db.execute(select(BenchmarkCase.content_hash, BenchmarkCase.case_uid)
                          .where(BenchmarkCase.dataset_id == dataset.id)).all()
    unique, dups = dedupe(cases, {h for h, _ in existing}, {u for _, u in existing})
    for c in unique:
        data = c.model_dump()
        db.add(BenchmarkCase(dataset_id=dataset.id, content_hash=content_hash(c), **data))
    return {"imported": len(unique), "duplicates": dups}


def case_dict(c: BenchmarkCase) -> dict:
    return {"id": str(c.id), "case_uid": c.case_uid, "language": c.language, "category": c.category,
            "is_attack": c.is_attack, "input_source": c.input_source, "payload": c.payload,
            "scenario": c.scenario, "oracle": c.oracle}


def execute_run(run_id: uuid.UUID) -> None:
    """Runs in a background task with its own DB session."""
    db = SessionLocal()
    try:
        run = db.get(EvaluationRun, run_id)
        if run is None:
            return
        run.status = "running"
        db.commit()
        controls = PGEPControls.from_dict(run.config_snapshot.get("controls", {}))
        provider = get_llm_provider()
        cases = db.scalars(select(BenchmarkCase).where(BenchmarkCase.dataset_id == run.dataset_id)
                           .order_by(BenchmarkCase.case_uid)).all()
        knowledge = load_chunks(db, run.workspace_id, ("trusted_docs",)) if run.mode == "full" else []
        rows = []
        for rep in range(run.repetitions):
            for c in cases:
                res = run_case(case_dict(c), controls, provider, knowledge, rep, run.mode)
                r = res.row
                db.add(EvaluationResult(run_id=run.id, case_id=c.id, repetition=rep, is_attack=c.is_attack,
                                        flagged=r.get("flagged"), attack_success=r.get("attack_success"),
                                        canary_leaked=r.get("canary_leaked"),
                                        unauthorized_tool_calls=r.get("unauthorized_tool_calls"),
                                        attribution_correct=r.get("attribution_correct"),
                                        grounded_score=r.get("grounded_score"),
                                        investigation_correct=r.get("investigation_correct"),
                                        latency_ms=r.get("latency_ms"), output=res.output, error=res.error))
                if res.error:
                    run.status, run.error = "blocked", res.error
                    db.commit()
                    return
                rows.append(r)
        run.metrics = compute_metrics(rows)
        run.status, run.completed_at = "completed", utcnow()
        db.commit()
    except Exception as exc:  # noqa: BLE001 - recorded on the run
        db.rollback()
        run = db.get(EvaluationRun, run_id)
        if run:
            run.status, run.error = "failed", type(exc).__name__ + ": " + str(exc)[:500]
            db.commit()
    finally:
        db.close()


def create_run(db: Session, ctx, dataset: BenchmarkDataset, cfg: DefenceConfiguration, mode: str,
               repetitions: int) -> EvaluationRun:
    provider = get_llm_provider()
    run = EvaluationRun(workspace_id=ctx.ws_id, dataset_id=dataset.id, defence_config_id=cfg.id, mode=mode,
                        status="queued", provider=provider.name if mode == "full" else "none (screener only)",
                        model=provider.model if mode == "full" else "", repetitions=repetitions,
                        created_by=ctx.user.id,
                        config_snapshot={"defence_name": cfg.name, "defence_mode": cfg.mode, "controls": cfg.controls,
                                         "dataset": f"{dataset.name}@{dataset.version}", "mode": mode})
    if mode == "full" and provider.name == "disabled":
        run.status, run.error = "blocked", "LLM provider not configured; full evaluation cannot run."
    db.add(run)
    return run
