# RAG architecture

- Ingestion: txt/md/json/csv/html/log → text extraction → cleaning → paragraph-aware chunks (~180 tokens, 30 overlap).
- Namespaces: `trusted_docs` (analyst uploads) and `untrusted_evidence` (session evidence indexed from honeypot data).
- Retrieval: lexical BM25 (`LexicalBM25Retriever`) because no embedding provider is configured. `PgVectorRetriever` is a
  placeholder that raises Not Configured.
- In PGEP mode trusted chunks and session evidence are placed in separately delimited prompt sections with provenance IDs;
  evidence retrieval is restricted to the conversation's session.
- Grounding helpers: lexical support scoring and precision/recall@k for evaluation.
