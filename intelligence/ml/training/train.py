"""Train baseline command classifiers on a *human-labelled* dataset.

Usage:
    python -m intelligence.ml.training.train --data path/to/labelled.csv [--config cfg.json] [--out var/models]

Uses GroupShuffleSplit on session_id so commands from one session never appear in both train and test.
"""

from __future__ import annotations

import argparse
import copy
import json
from datetime import UTC, datetime
from pathlib import Path

import joblib
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from intelligence.ml.data.schema import dataset_sha256, load_labelled_dataset
from intelligence.ml.evaluation.metrics import classification_metrics
from intelligence.ml.models.registry import DEFAULT_CONFIG, build_pipeline


def group_split(df: pd.DataFrame, test_size: float, random_state: int) -> tuple[pd.DataFrame, pd.DataFrame]:
    splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_state)
    train_idx, test_idx = next(splitter.split(df, df["label"], groups=df["session_id"]))
    return df.iloc[train_idx], df.iloc[test_idx]


def train_all(df: pd.DataFrame, out_dir: Path, config: dict | None = None, version: str | None = None) -> dict:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if config:
        cfg.update({k: v for k, v in config.items() if k != "models"})
        cfg["models"].update(config.get("models", {}))
    version = version or datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    train_df, test_df = group_split(df, cfg["test_size"], cfg["random_state"])
    overlap = set(train_df["session_id"]) & set(test_df["session_id"])
    assert not overlap, "group leakage between train and test"

    sha = dataset_sha256(df)
    results = []
    for name, params in cfg["models"].items():
        pipe = build_pipeline(name, params, cfg["tfidf"], cfg["random_state"])
        pipe.fit(train_df["command"].tolist(), train_df["label"].tolist())
        preds = pipe.predict(test_df["command"].tolist()).tolist()
        metrics = classification_metrics(test_df["label"].tolist(), preds)
        model_dir = out_dir / name / version
        model_dir.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipe, model_dir / "model.joblib")
        meta = {
            "name": name, "version": version, "algorithm": type(pipe.named_steps["clf"]).__name__,
            "params": params, "tfidf": cfg["tfidf"], "random_state": cfg["random_state"],
            "dataset_sha256": sha, "n_train": len(train_df), "n_test": len(test_df),
            "n_train_groups": int(train_df["session_id"].nunique()),
            "n_test_groups": int(test_df["session_id"].nunique()),
            "labels": sorted(df["label"].unique().tolist()), "metrics": metrics,
            "trained_at": datetime.now(UTC).isoformat(), "split": "GroupShuffleSplit(session_id)",
        }
        (model_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        results.append({**meta, "artifact_path": str(model_dir)})
    return {"version": version, "dataset_sha256": sha, "models": results}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", required=True)
    ap.add_argument("--config")
    ap.add_argument("--out", default="var/models")
    args = ap.parse_args(argv)
    df = load_labelled_dataset(args.data)
    cfg = json.loads(Path(args.config).read_text()) if args.config else None
    summary = train_all(df, Path(args.out), cfg)
    for m in summary["models"]:
        print(f"{m['name']}: macro_f1={m['metrics']['macro_f1']:.4f} (n_test={m['n_test']}) -> {m['artifact_path']}")
    print("Register models with: python -m scripts.register_models --dir", args.out)


if __name__ == "__main__":
    main()
