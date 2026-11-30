from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.db.models import ModelVersion


def register_from_dir(db: Session, models_dir: Path) -> list[str]:
    """Register model artifacts produced by intelligence.ml.training.train (reads metadata.json only)."""
    added = []
    for meta_path in sorted(models_dir.glob("*/*/metadata.json")):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        exists = db.scalar(select(ModelVersion).where(ModelVersion.name == meta["name"],
                                                      ModelVersion.version == meta["version"]))
        if exists:
            continue
        db.add(ModelVersion(name=meta["name"], version=meta["version"], algorithm=meta["algorithm"],
                            status="trained", metrics=meta["metrics"], params=meta.get("params", {}),
                            dataset_sha256=meta["dataset_sha256"], artifact_path=str(meta_path.parent)))
        added.append(f"{meta['name']}@{meta['version']}")
    return added
