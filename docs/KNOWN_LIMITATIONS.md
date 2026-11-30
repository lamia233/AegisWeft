# Known limitations

- No LLM provider is configured; Copilot answers and full evaluations are unavailable until one is.
- Prompt-injection screening is regex-based (EN/BN/Banglish); it misses paraphrases and will produce false positives.
- Benchmark fixtures are synthetic and unreviewed; no research results exist yet.
- ML models are untrained; no labelled dataset is bundled.
- Risk scores are heuristic; MITRE mappings are rule-based candidates from a curated subset.
- Retrieval is lexical BM25; no vector search.
- Rate limiting and background evaluation run in-process (single instance only).
- SQLite is not encrypted at rest.
- Docker Compose files were not executed on the target PC.
- No password reset / MFA; local accounts only.

## Evaluation (added 2026-11-30)

- No research results exist yet. The only end-to-end LLM run used a 1.5B local CPU model on 3 synthetic cases to check the pipeline.
- Oracles are string heuristics; attack success, groundedness and attribution need human spot-checks.
- `possible_instruction_contamination` is a keyword heuristic and will both miss and over-flag.
- C keeps quarantine off by default; the `+Q` ablation measures turning it on.
- Experiments run sequentially in an in-process background task; restarting the API stops a running experiment (it stays `running`).
- Detection rate is only defined for systems with the screener enabled (C and its ablations).
