"""Application configuration loaded from environment variables / .env (prefix AEGIS_)."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AEGIS_", env_file=PROJECT_ROOT / ".env", env_file_encoding="utf-8", extra="ignore"
    )

    env: str = "development"
    app_name: str = "AegisWeft"
    data_dir: Path = PROJECT_ROOT / "var"
    database_url: str = ""
    secret_key: str = ""
    access_token_minutes: int = 60
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"])
    max_upload_mb: int = 10
    login_rate_limit_per_minute: int = 10
    ingest_rate_limit_per_minute: int = 600
    copilot_rate_limit_per_minute: int = 30

    # LLM (provider-independent). "disabled" or "openai_compatible".
    llm_provider: str = ""
    llm_base_url: str = ""
    llm_api_key: str = ""
    llm_model: str = ""
    llm_timeout_seconds: float = 60.0
    llm_max_retries: int = 2
    llm_max_tokens: int = 1024
    llm_temperature: float = 0.0
    llm_seed: int | None = None
    # Some OpenAI-compatible servers reject response_format=json_object; set false for those.
    llm_json_mode: bool = True

    # Embeddings: "disabled" -> lexical retrieval fallback.
    embedding_provider: str = "disabled"

    # Future external integrations (not used in local mode).
    supabase_url: str = ""
    supabase_anon_key: str = ""
    redis_url: str = ""

    # Optional path to an official MITRE ATT&CK STIX bundle (enterprise-attack.json).
    mitre_stix_path: str = ""

    @property
    def is_production(self) -> bool:
        return self.env.lower() == "production"

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite:///{(self.data_dir / 'aegisweft.db').as_posix()}"

    @property
    def models_dir(self) -> Path:
        return self.data_dir / "models"

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    def resolved_secret_key(self) -> str:
        if self.secret_key:
            return self.secret_key
        if self.is_production:
            raise RuntimeError("AEGIS_SECRET_KEY must be set in production.")
        # Development only: persist a random key locally (var/ is git-ignored).
        self.data_dir.mkdir(parents=True, exist_ok=True)
        key_file = self.data_dir / ".dev_secret_key"
        if not key_file.exists():
            key_file.write_text(secrets.token_urlsafe(48), encoding="utf-8")
        return key_file.read_text(encoding="utf-8").strip()


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    return settings
