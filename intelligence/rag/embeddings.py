from __future__ import annotations

from typing import Protocol


class EmbeddingProvider(Protocol):
    name: str
    dimensions: int

    def embed(self, texts: list[str]) -> list[list[float]]: ...


class DisabledEmbeddings:
    name = "disabled"
    dimensions = 0

    def embed(self, texts: list[str]) -> list[list[float]]:
        raise RuntimeError("Embedding provider not configured; lexical retrieval fallback is in use.")
