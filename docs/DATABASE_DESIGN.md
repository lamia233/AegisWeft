# Database design

SQLAlchemy 2.x models in `backend/db/models.py`; migrations in `backend/migrations` (Alembic, `0001_initial_schema`).
UUID primary keys, UTC timestamps, JSON columns (JSONB on PostgreSQL), foreign keys with cascades, naming conventions.

| Table | Purpose |
|---|---|
| users, workspaces, workspace_members | identities, tenants, role per workspace |
| sensors | registered honeypots; only the SHA-256 of the ingest key is stored |
| attack_sessions, events, artifacts | normalized Cowrie data; `events.fingerprint` unique per workspace; raw record + provenance kept |
| analysis_runs, predictions, mitre_matches | rule/ML analysis outputs; MITRE rows are candidates linked to events |
| model_versions | trained ML artifacts (metadata only) |
| knowledge_documents, document_chunks | RAG corpus with `namespace` = trusted_docs / untrusted_evidence |
| conversations, messages, tool_invocations | Copilot history and tool-gateway decisions |
| defence_configurations | A/B/C presets and custom PGEP control sets |
| benchmark_datasets, benchmark_cases | AegisWeft-Bench, versioned, `content_hash` for duplicate detection |
| evaluation_runs, evaluation_results | run config snapshot, per-case outcomes, aggregate metrics |
| audit_logs | redacted security audit trail |

SQLite runs with WAL and foreign keys on. Moving to PostgreSQL: set `AEGIS_DATABASE_URL`, install a driver
(e.g. `psycopg[binary]`), run `alembic upgrade head`.
