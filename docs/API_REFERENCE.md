# API reference (v1)

Interactive OpenAPI docs: `http://127.0.0.1:8000/docs` (disabled when `AEGIS_ENV=production`).
Auth: `Authorization: Bearer <JWT>`; optional `X-Workspace-Id`. Errors: `{"error": {"code", "message", "details"}}`.
Lists return `{"items", "total", "page", "page_size"}`.

| Method & path | Permission | Notes |
|---|---|---|
| GET /health | public | liveness |
| GET /auth/bootstrap-status, POST /auth/bootstrap | public | first admin only; rate limited |
| POST /auth/login, GET /auth/me | public / user | login rate limited |
| GET/POST /sensors, PATCH/DELETE /sensors/{id} | read / sensors:manage | POST returns ingest key once |
| POST /sensors/{id}/import | events:ingest | Cowrie JSON/JSONL upload |
| POST /ingest/cowrie | X-Sensor-Key | idempotent batch ingestion (≤5000) |
| GET /sessions, GET /sessions/{id} | read | filters: q, src_ip, risk_level, login_success, synthetic, since, sort |
| POST /sessions/{id}/analyze, /index-evidence | analysis:run / knowledge:write | |
| GET /events, GET /events/{id} | read | passwords redacted without sensitive:read |
| GET /dashboard/stats, /intel/summary, /intel/rules, POST /intel/classify, GET /mitre/techniques | read | |
| /copilot/conversations[/{id}[/messages]] | copilot:use | per-user conversations |
| /knowledge/documents[/upload,/text,/{id}], POST /knowledge/search | read / knowledge:write | |
| /benchmark/datasets[/{id}/import,/cases,/export], PATCH /benchmark/cases/{id} | read / benchmark:write | |
| GET/POST /defences | read / evaluation:run | |
| POST /evaluation/screen, GET/POST /evaluation/runs, GET /evaluation/runs/{id}, GET /evaluation/compare | read / evaluation:run | |
| GET /system/health, POST /system/llm/test | read / settings:manage | |
| POST/DELETE /system/demo-data | settings:manage | synthetic only |
| GET /audit | audit:read | |
| GET/POST /users, PATCH /users/{id} | users:manage | |
| GET /ml/models, POST /ml/models/register, POST /ml/models/{id}/activate | read / models:manage | |
