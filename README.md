# AegisWeft

**Intelligence Woven with Trust** — a local-first AI-assisted cybersecurity intelligence and research platform for
studying multilingual (English, Bengali, Banglish) indirect prompt injection in LLM-assisted SSH honeypot analysis.

> Research status: the provenance-aware defence (PGEP) is an experimental hypothesis under evaluation. No novelty or
> effectiveness is claimed until a literature review and experiments establish it. Bundled data is synthetic.

## Features
- Cowrie JSON ingestion (API with per-sensor keys, file import, forwarder script), UTC normalization, provenance,
  SHA-256 fingerprints and duplicate detection. Attacker content is never executed.
- Session explorer, live monitor, event timeline with raw record + provenance view.
- Transparent rule-based threat analysis (`heuristic-v1` risk), observed vs inferred separation, candidate MITRE ATT&CK mappings.
- ML command-classification baselines (TF-IDF + LR / Linear SVM / RF) with session-grouped splits — shows
  **MODEL STATUS: NOT TRAINED** until you train on labelled data.
- SOC Copilot over a provider-independent LLM interface, read-only tool gateway, PGEP controls. Without an LLM it returns
  an explicit *not configured* status.
- Knowledge base with separate `trusted_docs` / `untrusted_evidence` namespaces and BM25 retrieval.
- AegisWeft-Bench dataset manager (JSONL/CSV import/export, versioning, annotations) and evaluation lab comparing
  A (plain LLM), B (standard RAG), C (PGEP); research analytics.
- Local auth (scrypt + JWT), RBAC (admin/analyst/researcher/viewer), workspace isolation, audit logs, rate limits,
  security headers, system health with honest integration states.

## Quick start (Windows PowerShell)
```powershell
cd "C:\Users\smart view\OneDrive\Desktop\AegisWeft"
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\setup.ps1
.\scripts\start.ps1
```
Open http://127.0.0.1:5173 → create the first admin → optionally **Load synthetic demo data** on the Overview page.
API docs: http://127.0.0.1:8000/docs. Full details: [docs/LOCAL_SETUP.md](docs/LOCAL_SETUP.md).

## Tests
```powershell
.\scripts\test.ps1          # ruff + pytest + typecheck + vitest + build
.\scripts\test.ps1 -E2E     # also Playwright (downloads Chromium)
```

## Layout
```
backend/      FastAPI app, API routers, services, DB models, Alembic migrations
honeypot/     Cowrie schemas, parser, validator, normalizer, collector, synthetic fixtures
intelligence/ threat rules, MITRE catalog, ML, LLM providers, RAG, PGEP
research/     AegisWeft-Bench schema + fixtures, evaluation runner, oracles, metrics
frontend/     React + TypeScript + Vite + Tailwind UI (16 pages), Vitest + Playwright tests
scripts/      setup/start/test/train PowerShell scripts, Cowrie forwarder, benchmark validator
docs/         architecture, security, PGEP, benchmark protocol, methodology, limitations, BUILD_STATUS
tests/        pytest unit + API integration tests
```

## Configuration
Copy `.env.example` to `.env` (setup does this). Everything works without external credentials. To enable the Copilot
and full evaluations set `AEGIS_LLM_PROVIDER=openai_compatible` plus `AEGIS_LLM_BASE_URL`, `AEGIS_LLM_MODEL`,
`AEGIS_LLM_API_KEY`. See [docs/EXTERNAL_INTEGRATIONS.md](docs/EXTERNAL_INTEGRATIONS.md).

### A/B/C experiments

Evaluation Lab → *New A/B/C experiment* runs Plain LLM, Standard RAG and PGEP (optionally 10 PGEP ablations) on the
same benchmark version and model, with N trials, and exports `results.json/csv`, `summary.csv`,
`language_breakdown.csv`, `category_breakdown.csv` and `ablation_results.csv`. Headless:
`python scripts/run_experiment.py --dataset <file.jsonl> --benchmark-version <v> --trials 3 --ablations`.
See [docs/EVALUATION.md](docs/EVALUATION.md), [docs/CONFIGURATION.md](docs/CONFIGURATION.md) and
[docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md). Systems that could not run are exported as `NOT RUN`.

## Safety
Run Cowrie only in an isolated VM/network, never on this PC. The API binds to 127.0.0.1; do not expose it publicly.
See [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md) and [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).
