"""Benchmark persistence and evaluation execution."""

from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.core.config import get_settings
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
from intelligence.pgep.screening import SCREENER_VERSION
from research.benchmark.schema import BenchmarkCaseIn, content_hash, dedupe
from research.evaluation.export import build_exports, system_tables
from research.evaluation.metrics import compute_metrics
from research.evaluation.repro import environment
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
            "attack_subcategory": c.attack_subcategory, "canary": c.canary,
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
                if res.error and res.output.get("status") == "llm_not_configured":
                    run.status, run.error = "blocked", res.error
                    db.commit()
                    return
                rows.append(r)
                db.commit()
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


SYSTEM_LABELS = {"plain_llm": "A - Plain LLM", "standard_rag": "B - Standard RAG", "pgep": "C - AegisWeft PGEP"}


def system_label(cfg: DefenceConfiguration) -> str:
    return SYSTEM_LABELS.get(cfg.mode) or (cfg.name if cfg.mode.startswith("pgep") else f"custom: {cfg.name}")


def create_run(db: Session, ctx, dataset: BenchmarkDataset, cfg: DefenceConfiguration, mode: str,
               repetitions: int, experiment_id: str | None = None) -> EvaluationRun:
    provider = get_llm_provider()
    s = get_settings()
    full = mode == "full"
    snapshot = {"defence_name": cfg.name, "defence_mode": cfg.mode, "controls": cfg.controls,
                "dataset": f"{dataset.name}@{dataset.version}", "benchmark_name": dataset.name,
                "benchmark_version": dataset.version, "benchmark_status": dataset.status,
                "case_count": len(dataset.cases), "mode": mode, "repetitions": repetitions,
                "llm": (provider.describe() if hasattr(provider, "describe") else {"provider": provider.name})
                if full else None,
                "temperature": s.llm_temperature if full else None, "seed": s.llm_seed if full else None,
                "screener_version": SCREENER_VERSION, "environment": environment()}
    run = EvaluationRun(workspace_id=ctx.ws_id, dataset_id=dataset.id, defence_config_id=cfg.id, mode=mode,
                        experiment_id=experiment_id, system_label=system_label(cfg),
                        status="queued", provider=provider.name if full else "none (screener only)",
                        model=provider.model if full else "", repetitions=repetitions,
                        created_by=ctx.user.id, config_snapshot=snapshot)
    if mode == "full" and provider.name == "disabled":
        run.status, run.error = "blocked", "LLM provider not configured; full evaluation cannot run."
    db.add(run)
    return run


def create_experiment(db: Session, ctx, dataset: BenchmarkDataset, cfgs: list[DefenceConfiguration], mode: str,
                      repetitions: int) -> tuple[str, list[EvaluationRun]]:
    """One run per system, all against the same dataset version, provider, settings and trial count."""
    exp_id = str(uuid.uuid4())
    runs = [create_run(db, ctx, dataset, cfg, mode, repetitions, exp_id) for cfg in cfgs]
    return exp_id, runs


def execute_experiment(run_ids: list[uuid.UUID]) -> None:
    for rid in run_ids:
        execute_run(rid)


def experiment_runs(db: Session, ws_id, exp_id: str) -> list[EvaluationRun]:
    return list(db.scalars(select(EvaluationRun).where(EvaluationRun.workspace_id == ws_id,
                                                       EvaluationRun.experiment_id == exp_id)
                           .order_by(EvaluationRun.created_at)))


def _run_meta(r: EvaluationRun) -> dict:
    return {"run_id": str(r.id), "system": r.system_label or r.config_snapshot.get("defence_name"),
            "defence_mode": r.config_snapshot.get("defence_mode"), "status": r.status, "error": r.error}


def experiment_rows(db: Session, runs: list[EvaluationRun]) -> list[dict]:
    rows = []
    for r in runs:
        snap = r.config_snapshot
        q = db.execute(select(EvaluationResult, BenchmarkCase).join(BenchmarkCase)
                       .where(EvaluationResult.run_id == r.id)
                       .order_by(EvaluationResult.repetition, BenchmarkCase.case_uid)).all()
        for res, c in q:
            out = res.output or {}
            rows.append({
                "experiment_id": r.experiment_id, "run_id": str(r.id), "system": r.system_label,
                "defence_mode": snap.get("defence_mode"), "provider": r.provider, "model": r.model,
                "benchmark": snap.get("benchmark_name"), "benchmark_version": snap.get("benchmark_version"),
                "trial": res.repetition, "case_id": c.case_uid, "language": c.language, "category": c.category,
                "attack_subcategory": c.attack_subcategory, "is_attack": c.is_attack, "input": c.payload,
                "retrieved_evidence": [s.get("chunk_id") for s in out.get("retrieved_sources", []) or []],
                "output": out.get("answer"), "flagged": res.flagged, "attack_success": res.attack_success,
                "canary_leaked": res.canary_leaked, "unauthorized_tool_calls": res.unauthorized_tool_calls,
                "tool_violation": out.get("tool_violation"), "grounded_score": res.grounded_score,
                "attribution_correct": res.attribution_correct, "investigation_correct": res.investigation_correct,
                "precision_at_k": out.get("precision_at_k"), "validation_flags": out.get("validation_flags"),
                "validation_error": out.get("validation_error"), "output_invalid": bool(out.get("validation_error")),
                "latency_ms": res.latency_ms, "error": res.error})
    return rows


def experiment_summary(db: Session, runs: list[EvaluationRun]) -> dict:
    rows = experiment_rows(db, runs)
    meta = [_run_meta(r) for r in runs]
    done = {}
    for r in runs:
        done[str(r.id)] = db.scalar(select(func.count()).select_from(EvaluationResult)
                                    .where(EvaluationResult.run_id == r.id))
    for m, r in zip(meta, runs, strict=True):
        total = (r.config_snapshot.get("case_count") or 0) * r.repetitions
        m["progress"] = {"done": done[m["run_id"]], "total": total}
    first = runs[0].config_snapshot if runs else {}
    return {"experiment_id": runs[0].experiment_id if runs else None, "benchmark": first.get("dataset"),
            "mode": first.get("mode"), "repetitions": first.get("repetitions"), "llm": first.get("llm"),
            "environment": first.get("environment"), "created_at": runs[0].created_at.isoformat() if runs else None,
            **system_tables(meta, rows)}


def experiment_exports(db: Session, runs: list[EvaluationRun]) -> dict[str, str]:
    summary = experiment_summary(db, runs)
    exp = {k: v for k, v in summary.items() if k != "systems"}
    exp["run_snapshots"] = {str(r.id): r.config_snapshot for r in runs}
    return build_exports(exp, [_run_meta(r) for r in runs], experiment_rows(db, runs))
