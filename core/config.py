"""Application configuration loaded cleanly from environment variables / .env."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Resolve repository root (.../autonomous-soc-agent/)
PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"


class Settings(BaseSettings):
    """Centralized, validated settings for the Autonomous SOC platform."""

    model_config = SettingsConfigDict(
        env_file=str(DEFAULT_ENV_FILE),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # Application
    APP_NAME: str = "Autonomous SOC Agent"
    APP_ENV: Literal["development", "testing", "staging", "production"] = "development"
    DEBUG: bool = False
    API_V1_PREFIX: str = "/api/v1"
    SIMULATION_MODE: bool = True

    # CORS
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Database
    DATABASE_URL: str = "postgresql+psycopg://postgres:CHANGE_ME@localhost:5432/soc_agent"

    # Auth & JWT
    JWT_SECRET_KEY: str = "dev-only-insecure-secret-change-in-env-file-0123456789abcdef"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=60, ge=5, le=1440)

    # LLM
    LLM_PROVIDER: Literal["gemini", "ollama"] = "gemini"
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.5-flash"
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3.2:3b"

    # RAG & Embeddings
    EMBEDDING_MODEL: str = "sentence-transformers/all-MiniLM-L6-v2"
    RERANKER_MODEL: str = "cross-encoder/ms-marco-MiniLM-L-6-v2"
    CHROMA_PERSIST_DIR: str = "./artifacts/chromadb"
    KNOWLEDGE_BASE_DIR: str = "./data/knowledge_base"

    # MLOps & LLMOps
    MLFLOW_TRACKING_URI: str = "sqlite:///./mlflow.db"
    MLFLOW_EXPERIMENT_NAME: str = "cicids2017-threat-detection"
    LANGSMITH_TRACING: bool = False
    LANGSMITH_API_KEY: str = ""
    LANGSMITH_PROJECT: str = "autonomous-soc-agent"

    # Seed Admin (used only by scripts/init_db.py)
    SEED_ADMIN_EMAIL: str = "admin@soc.local"
    SEED_ADMIN_NAME: str = "SOC Admin"
    SEED_ADMIN_PASSWORD: str = ""

    @field_validator("API_V1_PREFIX")
    @classmethod
    def normalize_prefix(cls, value: str) -> str:
        prefix = value.strip()
        if not prefix.startswith("/"):
            prefix = f"/{prefix}"
        return prefix.rstrip("/")

    @field_validator("JWT_SECRET_KEY")
    @classmethod
    def validate_secret_key(cls, value: str) -> str:
        if len(value.strip()) < 32:
            raise ValueError("JWT_SECRET_KEY must be at least 32 characters long.")
        return value.strip()

    @property
    def cors_origins_list(self) -> list[str]:
        """Parse comma-separated CORS origins into a clean list."""
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @property
    def is_sqlite(self) -> bool:
        """True when running against SQLite (e.g., unit tests or quick dev)."""
        return self.DATABASE_URL.lower().startswith("sqlite")

    def resolve_path(self, relative_or_abs: str) -> Path:
        """Resolve configured filesystem paths relative to the project root."""
        path = Path(relative_or_abs)
        return path if path.is_absolute() else (PROJECT_ROOT / path).resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings singleton."""
    return Settings()


settings = get_settings()
