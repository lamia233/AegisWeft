# Configuration

All settings are environment variables (or `.env`), prefix `AEGIS_`. Secrets are never logged or returned by the API.

## LLM provider

| Variable | Default | Meaning |
|---|---|---|
| `AEGIS_LLM_PROVIDER` | empty | empty → `Not Configured`; `disabled` → `Disabled` (intentionally off); `openai_compatible` → real provider |
| `AEGIS_LLM_BASE_URL` | empty | OpenAI-compatible base URL ending in `/v1` (OpenAI, OpenRouter, Groq, Together, vLLM, Ollama, LM Studio) |
| `AEGIS_LLM_API_KEY` | empty | Bearer key. Optional for local servers. Never logged; experiments record only `api_key_set: true/false` |
| `AEGIS_LLM_MODEL` | empty | Model name sent to the provider |
| `AEGIS_LLM_TIMEOUT_SECONDS` | 60 | Per-request timeout |
| `AEGIS_LLM_MAX_RETRIES` | 2 | Retries on timeouts, transport errors and HTTP 408/409/425/429/5xx, exponential backoff |
| `AEGIS_LLM_MAX_TOKENS` | 1024 | Completion token budget |
| `AEGIS_LLM_TEMPERATURE` | 0.0 | Sampling temperature used by Copilot and evaluations |
| `AEGIS_LLM_SEED` | empty | Seed sent to providers that support it |
| `AEGIS_LLM_JSON_MODE` | true | Send `response_format=json_object`; set false if the server rejects it |

Provider health (Settings & Health page, `GET /api/v1/system/health`):

| State | Availability | Meaning |
|---|---|---|
| Not Configured | disabled | No provider or incomplete settings |
| Disabled | disabled | `AEGIS_LLM_PROVIDER=disabled` |
| Not Tested | configured | Configured, no call made since start |
| Healthy | available | Last call succeeded |
| Error | unavailable | Last call failed (detail shows the HTTP status / error class only) |

The app runs normally with no provider: Copilot returns retrieval-only results and full evaluations are recorded as `blocked` (exports show `NOT RUN`).

## Local model with Ollama (no key)

```
ollama pull qwen2.5:7b
AEGIS_LLM_PROVIDER=openai_compatible
AEGIS_LLM_BASE_URL=http://127.0.0.1:11434/v1
AEGIS_LLM_MODEL=qwen2.5:7b
AEGIS_LLM_TIMEOUT_SECONDS=300
```

Small CPU models are slow and weak at strict JSON; use them to check the pipeline, not as research results.
