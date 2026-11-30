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
