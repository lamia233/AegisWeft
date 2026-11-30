from __future__ import annotations

from sklearn.feature_extraction.text import TfidfVectorizer

from intelligence.ml.preprocessing.text import normalize_command


def make_tfidf(params: dict | None = None) -> TfidfVectorizer:
    p = {"analyzer": "char_wb", "ngram_range": (2, 5), "min_df": 1, "max_features": 50000, "sublinear_tf": True}
    p.update(params or {})
    if isinstance(p.get("ngram_range"), list):
        p["ngram_range"] = tuple(p["ngram_range"])
    return TfidfVectorizer(preprocessor=normalize_command, **p)
