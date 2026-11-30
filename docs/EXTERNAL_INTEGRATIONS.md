# External integrations

| Integration | Status | To enable (user action) |
|---|---|---|
| LLM provider | Not Configured | Set `AEGIS_LLM_PROVIDER=openai_compatible`, `AEGIS_LLM_BASE_URL`, `AEGIS_LLM_MODEL`, `AEGIS_LLM_API_KEY` (or a local OpenAI-compatible server such as Ollama at `http://127.0.0.1:11434/v1`). Use Settings → Test LLM connection. |
| Embeddings / pgvector | Not implemented | Adapter placeholder in `intelligence/rag/retrieval.py`. |
| Supabase / PostgreSQL | Not Configured | Set `AEGIS_DATABASE_URL` to a PostgreSQL URL, install a driver, run migrations. Supabase Auth/Storage not integrated. |
| Redis | Not Configured | Needed only for multi-instance rate limiting / queues. |
| Cowrie | Not Configured | Run Cowrie in an isolated VM, register a sensor, run `scripts/forward_cowrie.py`. |
| MITRE ATT&CK STIX | Optional | Download the enterprise STIX bundle and set `AEGIS_MITRE_STIX_PATH`. |
