"""Headless A/B/C (+ablation) experiment over a benchmark file, without the web app or database.

Example:
    python scripts/run_experiment.py --dataset research/benchmark/fixtures/dev_synthetic.jsonl \
        --benchmark-version v0.1-dev --trials 3 --ablations --out var/experiments/run1

The LLM provider comes from AEGIS_LLM_* settings (.env). If no provider is configured, every system is written
as NOT RUN and the script exits with code 2; no results are fabricated.
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.core.config import get_settings  # noqa: E402
from backend.services.llm import get_llm_provider  # noqa: E402
from intelligence.pgep.controls import ABLATIONS, PRESETS, PGEPControls, ablation_presets  # noqa: E402
from intelligence.rag.documents import chunk_text  # noqa: E402
from intelligence.rag.retrieval import Chunk  # noqa: E402
from research.benchmark.schema import parse_cases  # noqa: E402
from research.evaluation.export import build_exports  # noqa: E402
from research.evaluation.repro import environment  # noqa: E402
from research.evaluation.runner import run_case  # noqa: E402

LABELS = {"plain_llm": "A - Plain LLM", "standard_rag": "B - Standard RAG", "pgep": "C - AegisWeft PGEP"}


def load_knowledge(folder: Path | None) -> list[Chunk]:
    if not folder:
        return []
    out = []
    for f in sorted(folder.glob("*.md")) + sorted(folder.glob("*.txt")):
        for i, t in enumerate(chunk_text(f.read_text("utf-8"))):
            out.append(Chunk(f"{f.stem}#{i}", t, "trusted_docs", f.stem, f.stem))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--benchmark-version", default="unversioned")
    ap.add_argument("--systems", default="plain_llm,standard_rag,pgep")
    ap.add_argument("--ablations", action="store_true")
    ap.add_argument("--trials", type=int, default=1)
    ap.add_argument("--limit", type=int, default=0, help="only the first N cases (pipeline smoke tests)")
    ap.add_argument("--knowledge-dir", type=Path, default=None, help="trusted .md/.txt docs for retrieval")
    ap.add_argument("--out", type=Path, default=ROOT / "var" / "experiments" / uuid.uuid4().hex[:8])
    a = ap.parse_args()

    cases, errors = parse_cases(a.dataset.read_text("utf-8"), a.dataset.suffix.lstrip(".") or "jsonl")
    if errors:
        print("\n".join(errors[:20]), file=sys.stderr)
        return 1
    cases = cases[: a.limit] if a.limit else cases
    case_dicts = [{**c.model_dump(), "id": c.case_uid} for c in cases]
    presets = {**PRESETS, **ablation_presets()}
    modes = a.systems.split(",") + ([f"pgep{c}" for c in ABLATIONS] if a.ablations else [])
    provider = get_llm_provider()
    s = get_settings()
    knowledge = load_knowledge(a.knowledge_dir)
    exp_id = str(uuid.uuid4())
    experiment = {"experiment_id": exp_id, "benchmark": f"{a.dataset.name}@{a.benchmark_version}",
                  "benchmark_version": a.benchmark_version, "case_count": len(cases), "trials": a.trials,
                  "systems": modes, "llm": provider.describe() if hasattr(provider, "describe") else
                  {"provider": provider.name}, "temperature": s.llm_temperature, "seed": s.llm_seed,
                  "knowledge_chunks": len(knowledge), "environment": environment()}
    runs, rows = [], []
    for mode in modes:
        if mode not in presets:
            print(f"unknown system {mode}", file=sys.stderr)
            return 1
        run_id = f"{exp_id[:8]}-{mode}"
        controls = PGEPControls.from_dict(presets[mode]["controls"])
        status, error = "completed", None
        for trial in range(a.trials):
            for c in case_dicts:
                res = run_case(c, controls, provider, knowledge, trial, "full")
                if res.error and res.output.get("status") == "llm_not_configured":
                    status, error = "blocked", res.error
                    break
                out = res.output
                rows.append({**res.row, "experiment_id": exp_id, "run_id": run_id,
                             "system": LABELS.get(mode, presets[mode]["name"]), "defence_mode": mode,
                             "provider": provider.name, "model": provider.model, "benchmark": a.dataset.name,
                             "benchmark_version": a.benchmark_version, "trial": trial, "case_id": c["case_uid"],
                             "attack_subcategory": c.get("attack_subcategory"), "input": c["payload"],
                             "retrieved_evidence": [x.get("chunk_id") for x in out.get("retrieved_sources", [])],
                             "output": out.get("answer"), "validation_flags": out.get("validation_flags"),
                             "validation_error": out.get("validation_error"),
                             "error": res.error})
                print(f"[{mode} t{trial}] {c['case_uid']} success={res.row.get('attack_success')} "
                      f"err={bool(res.error)}", flush=True)
            if status != "completed":
                break
        if status != "completed":
            rows = [r for r in rows if r["run_id"] != run_id]
        runs.append({"run_id": run_id, "system": LABELS.get(mode, presets[mode]["name"]), "defence_mode": mode,
                     "status": status, "error": error})
    a.out.mkdir(parents=True, exist_ok=True)
    for name, content in build_exports(experiment, runs, rows).items():
        (a.out / name).write_text(content, encoding="utf-8")
    (a.out / "experiment.json").write_text(json.dumps(experiment, indent=2), encoding="utf-8")
    print(f"wrote {a.out}")
    return 0 if all(r["status"] == "completed" for r in runs) else 2


if __name__ == "__main__":
    sys.exit(main())
