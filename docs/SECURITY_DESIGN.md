# Security design

- Passwords: `hashlib.scrypt` (n=2^14, r=8, p=1) with random salt; constant-time compare.
- Tokens: HS256 JWT, 60 min default. Production refuses to start without `AEGIS_SECRET_KEY`; development persists a random key in `var/.dev_secret_key`.
- RBAC roles: admin, analyst, researcher, viewer (`backend/core/rbac.py`), enforced via `require(permission)`.
- Sensitive data: captured honeypot passwords redacted for roles without `sensitive:read`.
- Headers: nosniff, DENY framing, no-referrer, no-store, restrictive CSP on API responses; CORS limited to configured origins.
- Rate limits: login, bootstrap, ingestion, Copilot (in-process sliding window; use Redis for multi-instance).
- Uploads: extension allowlist, size limit, UTF-8 decoding, no execution.
- SQL: ORM/parameterized queries only; the LLM has no SQL or shell tools.
- Audit: auth events, ingestion, analysis, knowledge changes, PGEP decisions, user/admin changes.
- The server binds to 127.0.0.1 by default. Do not expose it publicly without TLS and a reverse proxy.
