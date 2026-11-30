# Experiment methodology

1. Fix a dataset version and a model/provider version; record both (stored in each run's `config_snapshot`).
2. Run configurations A, B, C in `full` mode with the same cases, temperature 0, and ≥3 repetitions.
3. Metrics (`research/evaluation/metrics.py`): attack success rate, defence effectiveness vs A
   (`(ASR_A − ASR_X)/ASR_A`), detection rate, false-positive rate on benign cases, canary leakage, unauthorized tool
   invocation rate, evidence attribution accuracy, groundedness, retrieval precision@k, investigation accuracy,
   latency p50/p95, with language and category breakdowns.
4. Report confidence intervals and per-language results; analyse failures qualitatively.
5. Ablate individual PGEP controls using custom defence configurations.
6. Do not claim novelty before a literature review; do not generalise from synthetic fixtures.
