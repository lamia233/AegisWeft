"""Model definitions (baselines). Hyperparameters are configurable via the training config."""

from __future__ import annotations

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from intelligence.ml.features.vectorizers import make_tfidf

DEFAULT_CONFIG: dict = {
    "random_state": 42,
    "test_size": 0.25,
    "tfidf": {},
    "models": {
        "tfidf_logreg": {"C": 4.0, "max_iter": 2000, "class_weight": "balanced"},
        "tfidf_linear_svm": {"C": 1.0, "class_weight": "balanced"},
        "tfidf_random_forest": {"n_estimators": 300, "class_weight": "balanced", "n_jobs": -1},
    },
}


def build_pipeline(name: str, params: dict, tfidf_params: dict, random_state: int) -> Pipeline:
    if name == "tfidf_logreg":
        clf = LogisticRegression(random_state=random_state, **params)
    elif name == "tfidf_linear_svm":
        clf = LinearSVC(random_state=random_state, **params)
    elif name == "tfidf_random_forest":
        clf = RandomForestClassifier(random_state=random_state, **params)
    else:
        raise ValueError(f"unknown model {name}")
    return Pipeline([("tfidf", make_tfidf(tfidf_params)), ("clf", clf)])
