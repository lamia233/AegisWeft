# Build status

Last updated: 2026-11-30

| Area | Status |
|---|---|
| Backend API (FastAPI, /api/v1) | Done — auth, RBAC, sensors, ingestion, sessions/events, intel, MITRE, Copilot, knowledge, benchmark, evaluation, audit, users, health, ML registry |
| Database + Alembic | Done — SQLite default, migrations 0001, 0002 (benchmark v2 fields, experiment grouping) |
| Cowrie ingestion | Done — parser, validation, normalization, fingerprints, duplicates, file import, forwarder script |
| Threat rules + MITRE candidates | Done — curated subset; optional STIX loader |
| ML baselines | Done (code) — NOT TRAINED; needs labelled data |
| LLM abstraction | Done — OpenAI-compatible provider with retries, timeouts, seed, JSON mode, health states; verified against a local Ollama model (qwen2.5:1.5b); no hosted provider tested |
| RAG | Done — lexical BM25, trusted/untrusted namespaces |
| PGEP | Done (experimental) — adds output-policy checks (unsupported claims, prompt leakage, contamination), provenance metadata, full audit trail, 10 ablations. Effectiveness NOT established |
| AegisWeft-Bench + evaluation | Done — schema v2, review states, stats; A/B/C experiments with ablations, trials, reproducibility metadata, 6 export files, NOT RUN handling, headless CLI. Only 12 synthetic unreviewed dev cases exist |
| Frontend (16 pages) | Done |
| Tests | Backend 61 pytest, frontend 13 vitest, 1 Playwright E2E — all passing on Linux (Python 3.14, Node 22) |
| Docker Compose | Written, not executed |
| Windows verification | See README "Verification" |

Next: build and review AegisWeft-Bench 1.0 (native-speaker review for BN/BNG), choose the evaluation model(s), run A/B/C + ablations with ≥3 trials, literature review, labelled ML data.
