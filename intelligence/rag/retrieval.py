"""Retrieval abstraction. Local mode uses a lexical BM25 fallback (no vector infrastructure)."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field
from typing import Protocol

from intelligence.rag.documents import tokenize

TRUSTED_NAMESPACE = "trusted_docs"
UNTRUSTED_NAMESPACE = "untrusted_evidence"
NAMESPACES = (TRUSTED_NAMESPACE, UNTRUSTED_NAMESPACE)


@dataclass
class Chunk:
    chunk_id: str
    text: str
    namespace: str
    document_id: str = ""
    title: str = ""
    session_id: str | None = None
    meta: dict = field(default_factory=dict)


@dataclass
class RetrievedChunk:
    chunk: Chunk
    score: float


class Retriever(Protocol):
    method: str

    def search(self, query: str, chunks: list[Chunk], k: int = 5) -> list[RetrievedChunk]: ...


class LexicalBM25Retriever:
    """Okapi BM25 over the supplied candidate chunks (computed per query; fine for local-scale corpora)."""

    method = "lexical-bm25 (fallback, no embeddings)"

    def __init__(self, k1: float = 1.5, b: float = 0.75) -> None:
        self.k1, self.b = k1, b

    def search(self, query: str, chunks: list[Chunk], k: int = 5) -> list[RetrievedChunk]:
        q_terms = set(tokenize(query))
        if not q_terms or not chunks:
            return []
        docs = [tokenize(c.text) for c in chunks]
        n = len(docs)
        avgdl = sum(len(d) for d in docs) / n or 1.0
        df = Counter(t for d in docs for t in set(d))
        scored = []
        for chunk, terms in zip(chunks, docs, strict=True):
            tf = Counter(terms)
            score = 0.0
            for t in q_terms:
                if t not in tf:
                    continue
                idf = math.log(1 + (n - df[t] + 0.5) / (df[t] + 0.5))
                f = tf[t]
                score += idf * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * len(terms) / avgdl))
            if score > 0:
                scored.append(RetrievedChunk(chunk, round(score, 4)))
        scored.sort(key=lambda r: r.score, reverse=True)
        return scored[:k]


class PgVectorRetriever:
    """Placeholder for the future pgvector adapter. Not functional until PostgreSQL + embeddings exist."""

    method = "pgvector"

    def search(self, query: str, chunks: list[Chunk], k: int = 5) -> list[RetrievedChunk]:
        raise NotImplementedError("pgvector retrieval is not configured in local mode")
