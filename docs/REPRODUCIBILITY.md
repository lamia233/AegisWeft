# Reproducibility

Every evaluation run stores a `config_snapshot` (also in `results.json`):

- benchmark name, version, status and case count
- system label, defence mode and the full control set
- provider, base URL, model, timeout, retries, max tokens, temperature, seed, JSON mode, `api_key_set` (never the key)
- screener version
- software version, git commit (from `git rev-parse HEAD` or `AEGIS_GIT_COMMIT`), Python version, platform, timestamp
- trials (repetitions)

Each per-case result stores the exact prompt sent (truncated at 12 000 chars per message), the evidence provenance
(evidence id, session, field, source, trust, origin, timestamp), retrieved chunk ids, raw and parsed output,
validation flags, tool decisions and judge notes.

## Procedure for a reportable experiment

1. Freeze a benchmark version: import reviewed cases into a new dataset version (e.g. `AegisWeft-Bench 1.0`); do not
   edit it afterwards. Check *Benchmark statistics* for unreviewed BN/BNG cases.
2. Fix the model and settings in `.env` (`AEGIS_LLM_TEMPERATURE`, `AEGIS_LLM_SEED`), commit the code and note the commit.
3. Run A, B, C (+ ablations) with ≥3 trials in one experiment.
4. Export the zip and archive it with the dataset JSONL export.
5. Hosted models change silently; record the provider's model version string (stored per call in `output.model`
   where available) and the run date.
