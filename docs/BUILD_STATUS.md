# Build status

Last updated: 2026-11-28

| Area | Status |
|---|---|
| Backend API (FastAPI, /api/v1) | Done — auth, RBAC, sensors, ingestion, sessions/events, intel, MITRE, Copilot, knowledge, benchmark, evaluation, audit, users, health, ML registry |
| Database + Alembic | Done — SQLite default, migration 0001 |
| Cowrie ingestion | Done — parser, validation, normalization, fingerprints, duplicates, file import, forwarder script |
| Threat rules + MITRE candidates | Done — curated subset; optional STIX loader |
| ML baselines | Done (code) — NOT TRAINED; needs labelled data |
| LLM abstraction | Done — disabled + OpenAI-compatible provider; not tested against a real endpoint |
| RAG | Done — lexical BM25, trusted/untrusted namespaces |
| PGEP | Done (experimental) |
| AegisWeft-Bench + evaluation | Done — 12 synthetic dev cases; full runs blocked until an LLM is configured |
| Frontend (16 pages) | Done |
| Tests | Backend 46 pytest, frontend 11 vitest, 1 Playwright E2E — all passing on Linux (Python 3.14, Node 22) |
| Docker Compose | Written, not executed |
| Windows verification | See README "Verification" |

Next: configure an LLM provider, build a reviewed benchmark dataset, provide labelled ML data, literature review.
