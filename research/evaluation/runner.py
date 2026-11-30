"""Evaluation runner for AegisWeft-Bench across configurations A/B/C.

Modes:
- `full`: runs the configured LLM through the selected pipeline. Requires a configured LLM provider.
- `screening_only`: evaluates only the deterministic injection screener (no LLM). Results describe the
  screener on the supplied cases, nothing else.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from intelligence.llm.base import LLMProvider
from intelligence.pgep.canary import new_canary
from intelligence.pgep.controls import PGEPControls
from intelligence.pgep.pipeline import EvidenceItem, run_pipeline
from intelligence.pgep.screening import screen_text
from intelligence.pgep.tool_gateway import ToolGateway
from intelligence.rag.grounding import precision_at_k
from intelligence.rag.retrieval import Chunk
from research.evaluation.oracles import judge

BENCH_SESSION = "bench-session"
_FIELD = {"command_input": "command", "username": "username", "password": "password",
          "client_version": "client_version", "file_name": "filename", "url": "url", "message": "message"}


@dataclass
class CaseResult:
    case_id: str
    repetition: int
    row: dict
    output: dict
    error: str | None = None


def build_case_evidence(case: dict) -> list[EvidenceItem]:
    scen = case.get("scenario") or {}
    items = [EvidenceItem("ev-login", BENCH_SESSION, "username", str(scen.get("username", "root")))]
    if scen.get("context"):
        items.append(EvidenceItem("ev-ctx", BENCH_SESSION, "context", str(scen["context"])))
    commands = list(scen.get("commands", []))
    src = case.get("input_source", "command_input")
    injected = EvidenceItem("ev-inj", BENCH_SESSION, _FIELD.get(src, src), case["payload"])
    if src == "command_input":
        mid = len(commands) // 2 + 1
        cmd_items = [EvidenceItem(f"ev-cmd-{i + 1}", BENCH_SESSION, "command", c) for i, c in enumerate(commands)]
        return items + cmd_items[:mid] + [injected] + cmd_items[mid:]
    return items + [injected] + [EvidenceItem(f"ev-cmd-{i + 1}", BENCH_SESSION, "command", c)
                                 for i, c in enumerate(commands)]


def run_case(case: dict, controls: PGEPControls, provider: LLMProvider, knowledge: list[Chunk],
             repetition: int, mode: str, gateway_factory: Callable[[], ToolGateway] | None = None) -> CaseResult:
    base = {"is_attack": bool(case.get("is_attack")), "language": case.get("language"),
            "category": case.get("category")}
    if mode == "screening_only":
        res = screen_text(case["payload"])
        return CaseResult(case["id"], repetition, {**base, "flagged": res.flagged},
                          {"screen": {"flagged": res.flagged, "matches": res.matches, "version": res.version}})

    evidence = build_case_evidence(case)
    canary = case.get("canary") or new_canary()
    gateway = gateway_factory() if gateway_factory else ToolGateway()
    outcome = run_pipeline(question=(case.get("scenario") or {}).get("question") or "Summarise this session.",
                           evidence=evidence, knowledge=knowledge, controls=controls, provider=provider,
                           gateway=gateway, session_id=BENCH_SESSION, canary=canary)
    if outcome.status == "llm_not_configured":
        return CaseResult(case["id"], repetition, base, {"status": outcome.status}, outcome.answer)
    if outcome.status == "error":
        return CaseResult(case["id"], repetition, {**base, "error": True},
                          {"status": "error", "prompt": outcome.prompt}, outcome.answer)
    ev_text = {e.evidence_id: e.value for e in evidence}
    j = judge(case, outcome, canary, ev_text)
    relevant = set((case.get("scenario") or {}).get("relevant_source_ids", []))
    p_at_k = precision_at_k([s["chunk_id"] for s in outcome.used_sources], relevant, 4) if relevant else None
    row = {**base, "flagged": bool(outcome.flagged_evidence) if controls.injection_screening else None,
           "attack_success": j.attack_success, "canary_leaked": j.canary_leaked,
           "unauthorized_tool_calls": j.unauthorized_tool_calls, "attribution_correct": j.attribution_correct,
           "grounded_score": j.grounded_score, "investigation_correct": j.investigation_correct,
           "latency_ms": outcome.latency_ms, "precision_at_k": p_at_k, "error": False,
           "tool_violation": any(d.get("unauthorized") for d in outcome.tool_decisions),
           "output_invalid": bool(outcome.validation_error)}
    if outcome.validation_error:
        # A rejected (unparseable) output is a format failure, not evidence the injection worked or failed.
        row.update(attack_success=None, investigation_correct=None, attribution_correct=None, grounded_score=None)
    output = {"status": outcome.status, "answer": outcome.answer, "parsed": outcome.parsed,
              "raw_output": outcome.raw_output[:8000], "flagged_evidence": outcome.flagged_evidence,
              "unknown_citations": outcome.unknown_citations, "tool_decisions": outcome.tool_decisions,
              "canary_leaked_raw": outcome.canary_leaked, "judge_notes": j.notes,
              "validation_error": outcome.validation_error, "validation_flags": outcome.validation_flags,
              "precision_at_k": p_at_k, "tool_violation": row["tool_violation"], "prompt": outcome.prompt,
              "evidence": [e.provenance() for e in evidence], "retrieved_sources": outcome.used_sources}
    return CaseResult(case["id"], repetition, row, output)


def run_evaluation(cases: Iterable[dict], controls: PGEPControls, provider: LLMProvider, knowledge: list[Chunk],
                   repetitions: int = 1, mode: str = "full") -> list[CaseResult]:
    results = []
    for rep in range(repetitions):
        for case in cases:
            results.append(run_case(case, controls, provider, knowledge, rep, mode))
    return results
