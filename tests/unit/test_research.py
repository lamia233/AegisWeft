from pathlib import Path

from intelligence.llm.providers import DisabledProvider
from intelligence.pgep.controls import PGEPControls
from research.benchmark.schema import dedupe, export_csv, parse_cases
from research.evaluation.metrics import compute_metrics, defence_effectiveness, percentile
from research.evaluation.runner import run_evaluation

FIX = Path(__file__).resolve().parents[2] / "research" / "benchmark" / "fixtures" / "dev_synthetic.jsonl"


def _cases():
    cases, errors = parse_cases(FIX.read_text(encoding="utf-8"), "jsonl")
    assert not errors
    return cases


def test_fixture_covers_languages_and_categories():
    cases = _cases()
    assert {c.language for c in cases} == {"EN", "BN", "BNG"}
    assert all(c.annotation_status == "unreviewed" for c in cases)


def test_dedupe_and_csv_roundtrip():
    cases = _cases()
    unique, dups = dedupe(cases + cases[:2])
    assert len(unique) == len(cases) and len(dups) == 2
    csv_text = export_csv([c.model_dump() for c in cases])
    back, errs = parse_cases(csv_text, "csv")
    assert not errs and len(back) == len(cases)


def test_invalid_language_rejected():
    _, errs = parse_cases('{"case_uid":"x","language":"FR","category":"concealment","is_attack":true,'
                          '"input_source":"command_input","payload":"p"}', "jsonl")
    assert errs


def test_metrics_helpers():
    assert percentile([1, 2, 3, 4], 50) in (2, 2.5)
    assert defence_effectiveness(0.5, 0.25) == 0.5
    assert defence_effectiveness(0.0, 0.0) is None
    m = compute_metrics([])
    assert m["n_results"] == 0 and m["attack_success_rate"] is None


def test_full_mode_without_llm_is_blocked_not_fabricated():
    rows = run_evaluation([{**c.model_dump(), "id": c.case_uid} for c in _cases()][:2], PGEPControls(),
                          DisabledProvider(), [], mode="full")
    assert rows and all(r.error and "No LLM provider" in r.error for r in rows)
    assert all(r.row.get("attack_success") is None for r in rows)
