# Architecture

AegisWeft is a local-first modular monolith.

```
frontend/ (React + Vite)  --/api/v1-->  backend/ (FastAPI)
                                          ├─ api/v1/*        HTTP routers (auth, sensors, sessions, intel, copilot, knowledge, research, system)
                                          ├─ services/*      orchestration + persistence
                                          ├─ db/*            SQLAlchemy models, Alembic migrations
                                          └─ core/*          config, security, RBAC, errors, rate limiting, logging
honeypot/     Cowrie parser → validator → normalizer → ingestion (no command execution)
intelligence/ threat rules + MITRE catalog, ML baselines, LLM abstraction, RAG, PGEP defence
research/     AegisWeft-Bench schema/fixtures, evaluation runner, oracles, metrics
```

## Data flow
1. A sensor posts Cowrie JSON to `POST /api/v1/ingest/cowrie` (header `X-Sensor-Key`) or an analyst uploads a log file.
2. Records are validated (Pydantic), normalized to UTC, fingerprinted (SHA-256) and stored with provenance; duplicates are skipped.
3. Threat analysis (rule baseline `heuristic-v1`) writes an `AnalysisRun`, candidate `MitreMatch` rows and predictions.
4. The Copilot builds a prompt with trusted knowledge and untrusted session evidence through the PGEP pipeline. With no LLM
   provider configured it returns `llm_not_configured` and retrieval results only.
5. Evaluation runs execute benchmark cases against configuration A/B/C and persist per-case results and aggregate metrics.

## Boundaries
- Workspace isolation: every tenant-owned row carries `workspace_id`; all queries filter on the caller's workspace.
- Trust boundary: attacker-controlled fields are tagged `untrusted` at normalization and kept in the `untrusted_evidence`
  namespace, separate from `trusted_docs`.
- External services (LLM, embeddings, Supabase, Redis, live Cowrie) are optional adapters reporting explicit status.
