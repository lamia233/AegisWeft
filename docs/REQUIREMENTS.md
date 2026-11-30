# Requirements (summary)

Functional: local auth + RBAC; sensor registry and Cowrie ingestion; session/event exploration; transparent threat
analysis with candidate ATT&CK mappings; ML baselines that refuse to run untrained; knowledge base with trusted/untrusted
separation; SOC Copilot over a provider-independent LLM interface; AegisWeft-Bench management; evaluation of
A (plain LLM) / B (standard RAG) / C (PGEP); research analytics; audit logging; system health.

Non-functional: runs without any external credentials; SQLite by default, PostgreSQL-ready; no execution of attacker
content; explicit status (Connected / Not Configured / Disabled / Error / Healthy / Not Tested); synthetic data always
labelled; no fabricated metrics, annotations or model results.
