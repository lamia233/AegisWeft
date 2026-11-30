from __future__ import annotations

from functools import lru_cache

from backend.core.config import get_settings
from intelligence.llm.base import LLMProvider
from intelligence.llm.providers import build_provider


@lru_cache
def get_llm_provider() -> LLMProvider:
    s = get_settings()
    return build_provider(s.llm_provider, s.llm_base_url, s.llm_api_key, s.llm_model, s.llm_timeout_seconds,
                          s.llm_max_retries, s.llm_max_tokens, s.llm_seed, s.llm_json_mode,
                          s.llm_temperature)
