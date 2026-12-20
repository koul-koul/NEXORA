from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Application settings loaded from environment variables or repo-root .env."""

    model_config = SettingsConfigDict(
        env_file=str(REPO_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Database (PostgreSQL 16 in Docker/prod; falls back to SQLite if unset)
    database_url: str = "sqlite:///./nexora_dev.db"

    # CORS
    cors_origins: str = "http://localhost:3000,http://localhost:5173"

    # JWT / Auth
    jwt_secret_key: str = "dev-only-change-before-production"
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 60

    # Optional AI explanation integration
    llm_api_key: str = ""
    llm_provider: str = ""


@lru_cache
def get_settings() -> Settings:
    return Settings()
