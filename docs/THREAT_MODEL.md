# Threat model

| Threat | Mitigation | Residual risk |
|---|---|---|
| Indirect prompt injection via honeypot commands/usernames/URLs | provenance tags, trust boundaries, screening, quarantine, strict output schema, citation checks, read-only tool gateway, canary detection | paraphrased/novel injections can evade the regex screener; LLM may still be influenced |
| Attacker content executed on host | content is stored/displayed as text only; no shell/eval paths | — |
| Malicious log upload (size, encoding) | size limit, UTF-8 only, schema validation | parser DoS on very large valid files |
| Credential theft / brute force | scrypt hashing, login rate limit, JWT expiry | in-process limiter resets on restart |
| Cross-workspace data access | workspace filter on every query; tests cover isolation | — |
| Secret leakage in logs/audit | redaction filter | novel secret formats |
| Forged sensor ingestion | per-sensor random keys, only hashes stored, disable/delete | key theft from sensor host |
| Unsafe model artifacts | joblib loaded only from locally trained paths registered by an admin | — |
| Over-trust in outputs | risk = heuristic, MITRE = candidate, ML = NOT TRAINED until trained, synthetic labels | users may still misread results |
