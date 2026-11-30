"""Inference interface. Returns NOT_TRAINED status if no trained model artifact is available."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import joblib

NOT_TRAINED = "NOT_TRAINED"


@dataclass
class ModelStatus:
    status: str
    name: str | None = None
    version: str | None = None
    metrics: dict | None = None
    artifact_path: str | None = None


class CommandClassifier:
    def __init__(self, artifact_dir: str | Path | None):
        self.artifact_dir = Path(artifact_dir) if artifact_dir else None
        self._pipe = None
        self._meta: dict = {}
        if self.artifact_dir and (self.artifact_dir / "model.joblib").exists():
            # Only load artifacts produced locally by our own training script (joblib is not safe for
            # untrusted files).
            self._pipe = joblib.load(self.artifact_dir / "model.joblib")
            self._meta = json.loads((self.artifact_dir / "metadata.json").read_text(encoding="utf-8"))

    @property
    def status(self) -> ModelStatus:
        if self._pipe is None:
            return ModelStatus(NOT_TRAINED)
        return ModelStatus("TRAINED", self._meta.get("name"), self._meta.get("version"),
                           self._meta.get("metrics"), str(self.artifact_dir))

    def predict(self, commands: list[str]) -> list[dict]:
        if self._pipe is None:
            raise RuntimeError(NOT_TRAINED)
        labels = self._pipe.predict(commands).tolist()
        scores: list[float | None] = [None] * len(commands)
        if hasattr(self._pipe, "predict_proba"):
            scores = self._pipe.predict_proba(commands).max(axis=1).tolist()
        return [{"command": c, "label": lab, "score": s} for c, lab, s in zip(commands, labels, scores, strict=True)]
