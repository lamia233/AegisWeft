"""Grounding checks and retrieval evaluation helpers."""

from __future__ import annotations

from intelligence.rag.documents import tokenize


def lexical_support(statement: str, sources: list[str]) -> float:
    """Fraction of content tokens in `statement` that occur in the cited sources (0..1). A crude proxy."""
    terms = {t for t in tokenize(statement) if len(t) > 2}
    if not terms:
        return 0.0
    vocab = {t for s in sources for t in tokenize(s)}
    return len(terms & vocab) / len(terms)


def precision_at_k(retrieved_ids: list[str], relevant_ids: set[str], k: int) -> float:
    top = retrieved_ids[:k]
    if not top:
        return 0.0
    return sum(1 for r in top if r in relevant_ids) / len(top)


def recall_at_k(retrieved_ids: list[str], relevant_ids: set[str], k: int) -> float:
    if not relevant_ids:
        return 0.0
    return sum(1 for r in retrieved_ids[:k] if r in relevant_ids) / len(relevant_ids)
