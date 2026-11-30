# PGEP: Provenance-Gated Evidence Pipeline (experimental)

PGEP is the proposed defence under evaluation. It is not claimed to be novel or to eliminate prompt injection.

Controls (`intelligence/pgep/controls.py`, each toggleable):
retrieval, provenance_tagging, trust_separation, session_scoped_retrieval, instruction_data_separation,
injection_screening, quarantine_flagged_evidence, output_validation, evidence_verification, tool_gateway, audit_logging.

Presets: **A** plain LLM (all off), **B** standard RAG (retrieval only), **C** PGEP (all on except quarantine by default).

Pipeline: scope evidence to session → screen each untrusted item (EN/BN/Banglish regex screener) → optionally quarantine →
build prompt with random boundary tokens and `<trusted_knowledge>` / `<untrusted_evidence>` sections → call provider →
strict Pydantic parse (`CopilotOutput`) → drop citations to unknown evidence IDs → execute tool requests only through the
read-only allowlist → check for the synthetic canary → emit audit records.

Known limitations: regex screening misses paraphrases and other languages; output validation cannot detect subtle
manipulation; canary leakage only detects one exfiltration pattern.
