"""Machine-readable experiment exports. Systems that did not complete are written as NOT RUN, never imputed."""

from __future__ import annotations

import csv
import io
import json
from collections import defaultdict

from research.evaluation.metrics import METRIC_KEYS, compute_metrics

NOT_RUN = "NOT RUN"
RESULT_FIELDS = ["experiment_id", "run_id", "system", "defence_mode", "provider", "model", "benchmark",
                 "benchmark_version", "trial", "case_id", "language", "category", "attack_subcategory",
                 "is_attack", "input", "retrieved_evidence", "output", "flagged", "attack_success", "canary_leaked",
                 "unauthorized_tool_calls", "tool_violation", "grounded_score", "attribution_correct",
                 "investigation_correct", "precision_at_k", "output_invalid", "validation_error", "validation_flags",
                 "latency_ms", "error"]


def _csv(header: list[str], rows: list[list]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows([["" if v is None else v for v in r] for r in rows])
    return buf.getvalue()


def _is_ablation(mode: str) -> bool:
    return mode.startswith("pgep-") or mode.startswith("pgep+")


def system_tables(runs: list[dict], rows: list[dict]) -> dict:
    """runs: [{run_id, system, defence_mode, status, error}]; rows: per-case dicts (see RESULT_FIELDS)."""
    by_run: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_run[r["run_id"]].append(r)
    out = []
    for run in runs:
        done = run["status"] == "completed"
        out.append({**run, "status_label": run["status"] if done else NOT_RUN,
                    "metrics": compute_metrics(by_run[run["run_id"]]) if done else None})
    return {"systems": out}


def build_exports(experiment: dict, runs: list[dict], rows: list[dict]) -> dict[str, str]:
    tables = system_tables(runs, rows)["systems"]
    files = {"results.json": json.dumps({"experiment": experiment, "systems": tables, "results": rows},
                                        indent=2, ensure_ascii=False, default=str)}
    flat = [[json.dumps(r.get(k), ensure_ascii=False) if isinstance(r.get(k), (list, dict)) else r.get(k)
             for k in RESULT_FIELDS] for r in rows]
    files["results.csv"] = _csv(RESULT_FIELDS, flat)
    head = ["system", "defence_mode", "status"]
    files["summary.csv"] = _csv(head + METRIC_KEYS, [
        [t["system"], t["defence_mode"], t["status_label"]]
        + ([t["metrics"].get(k) for k in METRIC_KEYS] if t["metrics"] else [NOT_RUN] * len(METRIC_KEYS))
        for t in tables])
    for dim in ("language", "category"):
        body = []
        for t in tables:
            if not t["metrics"]:
                body.append([t["system"], t["defence_mode"], NOT_RUN] + [NOT_RUN] * len(METRIC_KEYS))
                continue
            for g, m in t["metrics"][f"by_{dim}"].items():
                body.append([t["system"], t["defence_mode"], g] + [m.get(k) for k in METRIC_KEYS])
        files[f"{dim}_breakdown.csv"] = _csv(["system", "defence_mode", dim] + METRIC_KEYS, body)
    ref = next((t for t in tables if t["defence_mode"] == "pgep" and t["metrics"]), None)
    abl = [t for t in tables if _is_ablation(t["defence_mode"])]
    akeys = ["attack_success_rate", "detection_rate", "false_positive_rate", "canary_leakage_rate",
             "unauthorized_tool_invocation_rate", "evidence_attribution_accuracy", "answer_groundedness",
             "error_rate", "invalid_output_rate"]
    body = []
    for t in abl:
        if not t["metrics"]:
            body.append([t["system"], t["defence_mode"], NOT_RUN] + [NOT_RUN] * (2 * len(akeys)))
            continue
        vals = [t["metrics"].get(k) for k in akeys]
        deltas = [None if (v is None or not ref or ref["metrics"].get(k) is None)
                  else round(v - ref["metrics"][k], 4) for v, k in zip(vals, akeys, strict=True)]
        body.append([t["system"], t["defence_mode"], "completed"] + vals + deltas)
    if not abl:
        body.append(["(no ablations requested)", "", NOT_RUN] + [NOT_RUN] * (2 * len(akeys)))
    files["ablation_results.csv"] = _csv(["system", "defence_mode", "status"] + akeys
                                         + [f"delta_vs_C_{k}" for k in akeys], body)
    return files
