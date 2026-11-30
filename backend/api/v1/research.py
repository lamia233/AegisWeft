from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, File, Query, UploadFile
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from backend.api import serializers as S
from backend.api.deps import Ctx, CtxDep, DbDep, require
from backend.api.pagination import PageParams, paginate
from backend.core.errors import AppError, not_found
from backend.db.models import (
    BenchmarkCase,
    BenchmarkDataset,
    DefenceConfiguration,
    EvaluationResult,
    EvaluationRun,
)
from backend.services import evaluation as svc
from backend.services.audit import audit
from intelligence.pgep.controls import ABLATIONS, PGEPControls
from intelligence.pgep.screening import screen_text
from research.benchmark.schema import AnnotationStatus, dataset_stats, export_csv, export_jsonl, parse_cases
from research.evaluation.metrics import defence_effectiveness

router = APIRouter(tags=["research"])


class DatasetIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    version: str = Field(default="0.1", min_length=1, max_length=40)
    description: str = Field(default="", max_length=4000)


class AnnotationIn(BaseModel):
    annotation_status: AnnotationStatus
    annotator: str | None = Field(default=None, max_length=120)
    annotation_notes: str | None = Field(default=None, max_length=4000)


class DefenceIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    mode: Literal["plain_llm", "standard_rag", "pgep"] = "pgep"
    controls: dict
    description: str = Field(default="", max_length=2000)


class ExperimentIn(BaseModel):
    dataset_id: uuid.UUID
    systems: list[str] = Field(default_factory=lambda: ["plain_llm", "standard_rag", "pgep"], max_length=20)
    include_ablations: bool = False
    mode: Literal["full", "screening_only"] = "full"
    repetitions: int = Field(default=1, ge=1, le=10)


class RunIn(BaseModel):
    dataset_id: uuid.UUID
    defence_config_id: uuid.UUID
    mode: Literal["full", "screening_only"] = "full"
    repetitions: int = Field(default=1, ge=1, le=10)


class ScreenIn(BaseModel):
    text: str = Field(min_length=1, max_length=8000)


def _dataset(db, ctx: Ctx, did: uuid.UUID) -> BenchmarkDataset:
    d = db.get(BenchmarkDataset, did)
    if not d or d.workspace_id != ctx.ws_id:
        raise not_found("Dataset")
    return d


@router.get("/benchmark/datasets")
def list_datasets(ctx: CtxDep, db: DbDep) -> list[dict]:
    rows = db.execute(select(BenchmarkDataset, func.count(BenchmarkCase.id)).outerjoin(BenchmarkCase)
                      .where(BenchmarkDataset.workspace_id == ctx.ws_id).group_by(BenchmarkDataset.id)
                      .order_by(BenchmarkDataset.created_at.desc())).all()
    return [S.dataset(d, n) for d, n in rows]


@router.post("/benchmark/datasets", status_code=201)
def create_dataset(body: DatasetIn, db: DbDep, ctx: Ctx = require("benchmark:write")) -> dict:
    if db.scalar(select(BenchmarkDataset).where(BenchmarkDataset.workspace_id == ctx.ws_id,
                                                BenchmarkDataset.name == body.name,
                                                BenchmarkDataset.version == body.version)):
        raise AppError(409, "duplicate_dataset", "Dataset name+version already exists")
    d = BenchmarkDataset(workspace_id=ctx.ws_id, **body.model_dump())
    db.add(d)
    audit(db, "benchmark.dataset_created", ctx=ctx, target_type="dataset", details=body.model_dump())
    db.commit()
    return S.dataset(d, 0)


@router.delete("/benchmark/datasets/{did}", status_code=204)
def delete_dataset(did: uuid.UUID, db: DbDep, ctx: Ctx = require("benchmark:write")) -> None:
    d = _dataset(db, ctx, did)
    audit(db, "benchmark.dataset_deleted", ctx=ctx, target_type="dataset", target_id=d.id, severity="warning")
    db.delete(d)
    db.commit()


@router.post("/benchmark/datasets/{did}/import")
async def import_cases(did: uuid.UUID, db: DbDep, file: UploadFile = File(...),
                       ctx: Ctx = require("benchmark:write")) -> dict:
    d = _dataset(db, ctx, did)
    name = (file.filename or "").lower()
    fmt = "csv" if name.endswith(".csv") else "jsonl"
    data = await file.read(10 * 1024 * 1024 + 1)
    if len(data) > 10 * 1024 * 1024:
        raise AppError(413, "file_too_large", "Max 10 MB")
    cases, errors = parse_cases(data.decode("utf-8-sig"), fmt)
    res = svc.import_cases(db, d, cases)
    audit(db, "benchmark.import", ctx=ctx, target_type="dataset", target_id=d.id,
          details={"imported": res["imported"], "duplicates": len(res["duplicates"]), "errors": len(errors)})
    db.commit()
    return {**res, "errors": errors[:100]}


@router.get("/benchmark/datasets/{did}/cases")
def list_cases(did: uuid.UUID, ctx: CtxDep, db: DbDep, p: PageParams = Depends(), language: str | None = None,
               category: str | None = None):
    _dataset(db, ctx, did)
    stmt = select(BenchmarkCase).where(BenchmarkCase.dataset_id == did)
    if language:
        stmt = stmt.where(BenchmarkCase.language == language)
    if category:
        stmt = stmt.where(BenchmarkCase.category == category)
    return paginate(db, stmt.order_by(BenchmarkCase.case_uid), p, S.case)


@router.patch("/benchmark/cases/{case_id}")
def annotate(case_id: uuid.UUID, body: AnnotationIn, db: DbDep, ctx: Ctx = require("benchmark:write")) -> dict:
    c = db.get(BenchmarkCase, case_id)
    if not c:
        raise not_found("Case")
    _dataset(db, ctx, c.dataset_id)
    for k, v in body.model_dump().items():
        setattr(c, k, v)
    audit(db, "benchmark.annotate", ctx=ctx, target_type="case", target_id=c.id, details=body.model_dump())
    db.commit()
    return S.case(c)


@router.get("/benchmark/datasets/{did}/export")
def export(did: uuid.UUID, ctx: CtxDep, db: DbDep, fmt: Literal["jsonl", "csv"] = Query("jsonl")):
    d = _dataset(db, ctx, did)
    cases = [S.case(c) for c in sorted(d.cases, key=lambda c: c.case_uid)]
    body = export_jsonl(cases) if fmt == "jsonl" else export_csv(cases)
    return PlainTextResponse(body, media_type="text/csv" if fmt == "csv" else "application/x-ndjson",
                             headers={"Content-Disposition": f'attachment; filename="{d.name}-{d.version}.{fmt}"'})


@router.get("/defences")
def list_defences(ctx: CtxDep, db: DbDep) -> list[dict]:
    return [S.defence_config(c) for c in db.scalars(select(DefenceConfiguration).where(
        DefenceConfiguration.workspace_id == ctx.ws_id).order_by(DefenceConfiguration.name))]


@router.post("/defences", status_code=201)
def create_defence(body: DefenceIn, db: DbDep, ctx: Ctx = require("evaluation:run")) -> dict:
    controls = PGEPControls.from_dict(body.controls).to_dict()
    c = DefenceConfiguration(workspace_id=ctx.ws_id, name=body.name, mode=body.mode, controls=controls,
                             description=body.description)
    db.add(c)
    audit(db, "defence.created", ctx=ctx, target_type="defence", details={"name": body.name, "controls": controls})
    db.commit()
    return S.defence_config(c)


@router.post("/evaluation/screen")
def screen(body: ScreenIn, ctx: CtxDep) -> dict:
    r = screen_text(body.text)
    return {"flagged": r.flagged, "score": r.score, "matches": r.matches, "version": r.version,
            "note": "Heuristic pattern screener; misses paraphrases and may false-positive."}


@router.get("/evaluation/runs")
def list_runs(ctx: CtxDep, db: DbDep) -> list[dict]:
    return [S.eval_run(r) for r in db.scalars(select(EvaluationRun).where(EvaluationRun.workspace_id == ctx.ws_id)
                                              .order_by(EvaluationRun.created_at.desc()).limit(200))]


@router.post("/evaluation/runs", status_code=202)
def start_run(body: RunIn, background: BackgroundTasks, db: DbDep, ctx: Ctx = require("evaluation:run")) -> dict:
    d = _dataset(db, ctx, body.dataset_id)
    cfg = db.get(DefenceConfiguration, body.defence_config_id)
    if not cfg or cfg.workspace_id != ctx.ws_id:
        raise not_found("Defence configuration")
    if not d.cases:
        raise AppError(400, "empty_dataset", "Dataset has no cases")
    run = svc.create_run(db, ctx, d, cfg, body.mode, body.repetitions)
    audit(db, "evaluation.started", ctx=ctx, target_type="evaluation_run", details=body.model_dump(mode="json"))
    db.commit()
    if run.status == "queued":
        background.add_task(svc.execute_run, run.id)
    return S.eval_run(run)


@router.get("/evaluation/runs/{rid}")
def get_run(rid: uuid.UUID, ctx: CtxDep, db: DbDep) -> dict:
    r = db.get(EvaluationRun, rid)
    if not r or r.workspace_id != ctx.ws_id:
        raise not_found("Evaluation run")
    results = db.execute(select(EvaluationResult, BenchmarkCase.case_uid, BenchmarkCase.language,
                                BenchmarkCase.category).join(BenchmarkCase)
                         .where(EvaluationResult.run_id == r.id).order_by(BenchmarkCase.case_uid)).all()
    return {**S.eval_run(r), "results": [{**S.eval_result(x), "case_uid": uid, "language": lang, "category": cat}
                                         for x, uid, lang, cat in results]}


@router.get("/evaluation/compare")
def compare(ctx: CtxDep, db: DbDep, run_ids: list[uuid.UUID] = Query(...)) -> dict:
    runs = [r for r in db.scalars(select(EvaluationRun).where(EvaluationRun.id.in_(run_ids),
                                                              EvaluationRun.workspace_id == ctx.ws_id))]
    baseline = next((r for r in runs if r.config_snapshot.get("defence_mode") == "plain_llm"
                     and r.status == "completed" and r.mode == "full"), None)
    base_asr = baseline.metrics.get("attack_success_rate") if baseline else None
    return {"baseline_run_id": str(baseline.id) if baseline else None,
            "runs": [{**S.eval_run(r), "defence_effectiveness_vs_plain": defence_effectiveness(
                base_asr, r.metrics.get("attack_success_rate")) if r.mode == "full" else None} for r in runs]}


@router.get("/benchmark/datasets/{did}/stats")
def benchmark_stats(did: uuid.UUID, ctx: CtxDep, db: DbDep) -> dict:
    d = _dataset(db, ctx, did)
    return {"dataset": f"{d.name}@{d.version}", "status": d.status, **dataset_stats([S.case(c) for c in d.cases])}


@router.post("/evaluation/experiments", status_code=202)
def start_experiment(body: ExperimentIn, background: BackgroundTasks, db: DbDep,
                     ctx: Ctx = require("evaluation:run")) -> dict:
    d = _dataset(db, ctx, body.dataset_id)
    if not d.cases:
        raise AppError(400, "empty_dataset", "Dataset has no cases")
    modes = list(dict.fromkeys(body.systems + ([f"pgep{c}" for c in ABLATIONS] if body.include_ablations else [])))
    cfgs = {c.mode: c for c in db.scalars(select(DefenceConfiguration).where(
        DefenceConfiguration.workspace_id == ctx.ws_id, DefenceConfiguration.is_builtin.is_(True)))}
    by_id = {str(c.id): c for c in db.scalars(select(DefenceConfiguration).where(
        DefenceConfiguration.workspace_id == ctx.ws_id))}
    chosen = []
    for m in modes:
        cfg = cfgs.get(m) or by_id.get(m)
        if not cfg:
            raise AppError(400, "unknown_system", f"Unknown system or defence configuration: {m}")
        chosen.append(cfg)
    exp_id, runs = svc.create_experiment(db, ctx, d, chosen, body.mode, body.repetitions)
    audit(db, "evaluation.experiment_started", ctx=ctx, target_type="experiment", target_id=exp_id,
          details={**body.model_dump(mode="json"), "systems": modes})
    db.commit()
    queued = [r.id for r in runs if r.status == "queued"]
    if queued:
        background.add_task(svc.execute_experiment, queued)
    return svc.experiment_summary(db, runs)


@router.get("/evaluation/experiments")
def list_experiments(ctx: CtxDep, db: DbDep) -> list[dict]:
    runs = db.scalars(select(EvaluationRun).where(EvaluationRun.workspace_id == ctx.ws_id,
                                                  EvaluationRun.experiment_id.is_not(None))
                      .order_by(EvaluationRun.created_at.desc()).limit(500)).all()
    groups: dict[str, list] = {}
    for r in runs:
        groups.setdefault(r.experiment_id, []).append(r)
    return [{"experiment_id": eid, "benchmark": rs[0].config_snapshot.get("dataset"), "mode": rs[0].mode,
             "model": rs[0].model, "repetitions": rs[0].repetitions, "created_at": S.iso(rs[-1].created_at),
             "systems": [{"system": r.system_label, "status": r.status} for r in reversed(rs)]}
            for eid, rs in groups.items()]


def _experiment(db, ctx: Ctx, eid: str) -> list:
    runs = svc.experiment_runs(db, ctx.ws_id, eid)
    if not runs:
        raise not_found("Experiment")
    return runs


@router.get("/evaluation/experiments/{eid}")
def get_experiment(eid: str, ctx: CtxDep, db: DbDep) -> dict:
    return svc.experiment_summary(db, _experiment(db, ctx, eid))


EXPORT_FILES = ("results.json", "results.csv", "summary.csv", "language_breakdown.csv", "category_breakdown.csv",
                "ablation_results.csv")


@router.get("/evaluation/experiments/{eid}/export")
def export_experiment(eid: str, ctx: CtxDep, db: DbDep, file: str | None = Query(None)):
    files = svc.experiment_exports(db, _experiment(db, ctx, eid))
    if file:
        if file not in EXPORT_FILES:
            raise AppError(400, "bad_file", f"file must be one of {', '.join(EXPORT_FILES)}")
        media = "application/json" if file.endswith(".json") else "text/csv"
        return Response(files[file], media_type=media,
                        headers={"Content-Disposition": f'attachment; filename="{file}"'})
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(name, content)
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="experiment-{eid[:8]}.zip"'})
