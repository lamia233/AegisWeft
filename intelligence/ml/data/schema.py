"""Labelled dataset contract for command classification.

Required columns: session_id (grouping key), command (text), label (human-assigned class).
Optional: annotator, source. Labels must come from human review; do not generate them automatically.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pandas as pd

REQUIRED_COLUMNS = ("session_id", "command", "label")


class DatasetError(ValueError):
    pass


def load_labelled_dataset(path: str | Path) -> pd.DataFrame:
    path = Path(path)
    if path.suffix.lower() == ".csv":
        df = pd.read_csv(path, dtype=str)
    elif path.suffix.lower() in (".jsonl", ".ndjson"):
        df = pd.read_json(path, lines=True, dtype=str)
    else:
        raise DatasetError("dataset must be .csv or .jsonl")
    return validate_dataset(df)


def validate_dataset(df: pd.DataFrame) -> pd.DataFrame:
    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise DatasetError(f"missing required columns: {missing}")
    df = df.dropna(subset=list(REQUIRED_COLUMNS)).copy()
    for col in REQUIRED_COLUMNS:
        df[col] = df[col].astype(str).str.strip()
    df = df[(df["command"] != "") & (df["label"] != "")]
    if df["session_id"].nunique() < 4:
        raise DatasetError("need at least 4 distinct session_id groups for group-aware splitting")
    if df["label"].nunique() < 2:
        raise DatasetError("need at least 2 distinct labels")
    return df.reset_index(drop=True)


def dataset_sha256(df: pd.DataFrame) -> str:
    payload = df[list(REQUIRED_COLUMNS)].to_csv(index=False).encode()
    return hashlib.sha256(payload).hexdigest()
