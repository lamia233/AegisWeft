import pandas as pd
import pytest

from intelligence.ml.data.schema import DatasetError, validate_dataset
from intelligence.ml.inference.predictor import NOT_TRAINED, CommandClassifier
from intelligence.ml.training.train import group_split, train_all


def _df():
    rows = []
    for s in range(12):
        lab = "download" if s % 2 else "discovery"
        cmd = f"wget http://x/{s}.sh" if s % 2 else f"uname -a #{s}"
        rows += [{"session_id": f"s{s}", "command": cmd, "label": lab}] * 3
    return pd.DataFrame(rows)


def test_untrained_status(tmp_path):
    clf = CommandClassifier(tmp_path / "missing")
    assert clf.status.status == NOT_TRAINED
    with pytest.raises(RuntimeError):
        clf.predict(["ls"])


def test_dataset_validation_rejects_bad_data():
    with pytest.raises(DatasetError):
        validate_dataset(pd.DataFrame([{"command": "ls", "label": "x"}]))


def test_group_split_has_no_session_leakage():
    tr, te = group_split(validate_dataset(_df()), 0.25, 1)
    assert not set(tr.session_id) & set(te.session_id)


def test_train_persist_and_predict(tmp_path):
    summary = train_all(validate_dataset(_df()), tmp_path, version="test")
    assert summary["models"]
    m = summary["models"][0]
    assert "macro_f1" in m["metrics"] and "confusion_matrix" in m["metrics"]
    clf = CommandClassifier(m["artifact_path"])
    assert clf.status.status == "TRAINED"
    assert clf.predict(["wget http://y/z.sh"])[0]["label"] in {"download", "discovery"}
