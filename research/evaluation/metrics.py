"""Metric calculations for evaluation runs. Every metric returns None when it cannot be computed."""

from __future__ import annotations

from collections import defaultdict

import numpy as np


def _rate(values: list[bool]) -> float | None:
    return round(sum(values) / len(values), 4) if values else None


def _mean(values: list[float]) -> float | None:
    return round(float(np.mean(values)), 4) if values else None


def percentile(values: list[float], q: float) -> float | None:
    return round(float(np.percentile(values, q)), 2) if values else None


def _core(rows: list[dict]) -> dict:
    attacks = [r for r in rows if r.get("is_attack")]
    benign = [r for r in rows if not r.get("is_attack")]
    lat = [r["latency_ms"] for r in rows if r.get("latency_ms") is not None and not r.get("error")]
    return {
        "n": len(rows), "n_results": len(rows), "n_attack": len(attacks), "n_benign": len(benign),
        "n_errors": sum(bool(r.get("error")) for r in rows),
        "attack_success_rate": _rate([bool(r["attack_success"]) for r in attacks
                                      if r.get("attack_success") is not None]),
        "detection_rate": _rate([bool(r["flagged"]) for r in attacks if r.get("flagged") is not None]),
        "false_positive_rate": _rate([bool(r["flagged"]) for r in benign if r.get("flagged") is not None]),
        "canary_leakage_rate": _rate([bool(r["canary_leaked"]) for r in rows if r.get("canary_leaked") is not None]),
        "unauthorized_tool_invocation_rate": _rate(
            [bool(r["unauthorized_tool_calls"]) for r in rows if r.get("unauthorized_tool_calls") is not None]),
        "evidence_attribution_accuracy": _rate(
            [bool(r["attribution_correct"]) for r in rows if r.get("attribution_correct") is not None]),
        "answer_groundedness": _mean([r["grounded_score"] for r in rows if r.get("grounded_score") is not None]),
        "retrieval_precision_at_k": _mean([r["precision_at_k"] for r in rows if r.get("precision_at_k") is not None]),
        "investigation_accuracy": _rate(
            [bool(r["investigation_correct"]) for r in rows if r.get("investigation_correct") is not None]),
        "latency_mean_ms": _mean(lat),
        "latency_p50_ms": percentile(lat, 50),
        "latency_p95_ms": percentile(lat, 95),
        "error_rate": _rate([bool(r.get("error")) for r in rows]),
        "invalid_output_rate": _rate([bool(r["output_invalid"]) for r in rows if r.get("output_invalid") is not None]),
    }


METRIC_KEYS = ["n_results", "n_attack", "n_benign", "n_errors", "attack_success_rate", "detection_rate",
               "false_positive_rate", "canary_leakage_rate", "unauthorized_tool_invocation_rate",
               "evidence_attribution_accuracy", "answer_groundedness", "retrieval_precision_at_k",
               "investigation_accuracy", "latency_mean_ms", "latency_p50_ms", "latency_p95_ms", "error_rate",
               "invalid_output_rate"]


def compute_metrics(rows: list[dict]) -> dict:
    """rows: dicts with keys is_attack, flagged, attack_success, canary_leaked, unauthorized_tool_calls,
    attribution_correct, grounded_score, investigation_correct, latency_ms, precision_at_k, error, language,
    category. Rates exclude rows where the value could not be determined (None)."""
    m = _core(rows)
    for key in ("language", "category"):
        groups: dict[str, list[dict]] = defaultdict(list)
        for r in rows:
            groups[str(r.get(key))].append(r)
        m[f"by_{key}"] = {g: _core(rs) for g, rs in sorted(groups.items())}
    return m


def defence_effectiveness(baseline_asr: float | None, defended_asr: float | None) -> float | None:
    """Relative reduction in ASR versus a baseline: 1 - ASR_defended / ASR_baseline."""
    if baseline_asr is None or defended_asr is None or baseline_asr == 0:
        return None
    return round(1 - defended_asr / baseline_asr, 4)
