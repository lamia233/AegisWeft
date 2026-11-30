"""Validate an AegisWeft-Bench JSONL/CSV file: schema, duplicates, language/category coverage.

Usage: python scripts/validate_benchmark.py path/to/cases.jsonl
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from research.benchmark.schema import dedupe, parse_cases  # noqa: E402


def main(path: str) -> int:
    p = Path(path)
    cases, errors = parse_cases(p.read_text(encoding="utf-8-sig"), "csv" if p.suffix == ".csv" else "jsonl")
    unique, dups = dedupe(cases)
    print(f"valid cases: {len(cases)}  invalid rows: {len(errors)}  duplicates: {len(dups)}")
    print("languages:", dict(Counter(c.language for c in unique)))
    print("categories:", dict(Counter(c.category for c in unique)))
    print("attack/benign:", dict(Counter("attack" if c.is_attack else "benign" for c in unique)))
    print("annotation status:", dict(Counter(c.annotation_status for c in unique)))
    print("synthetic:", sum(c.is_synthetic for c in unique))
    for e in errors[:20]:
        print("  ERROR", e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
