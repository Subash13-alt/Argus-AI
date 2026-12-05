"""Application configuration loaded from environment variables."""

from functools import lru_cache
import os
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import BaseModel, Field

_BACKEND_DIR = Path(__file__).resolve().parents[1]
_REPO_DIR = _BACKEND_DIR.parent
for _env_candidate in (_BACKEND_DIR / ".env", _REPO_DIR / ".env"):
    if _env_candidate.exists():
        load_dotenv(_env_candidate, override=False)

try:
    from pydantic_settings import BaseSettings, SettingsConfigDict

    class Settings(BaseSettings):
        """Runtime settings for the ARGUS AI backend."""

        model_config = SettingsConfigDict(
            env_file=(".env", "../.env"),
            env_file_encoding="utf-8",
            extra="ignore",
        )

        app_name: str = "ARGUS AI Backend"
        app_env: str = "development"
        debug: bool = True

        database_url: str = "sqlite:///./argus_ai.db"

        security_engine_mode: Literal["mock", "real"] = "real"
        security_engine_fail_closed: bool = True
        local_llm_enabled: bool = True

        cors_origins: str = Field(
            default=(
                "http://localhost:3000,http://localhost:5173,"
                "http://127.0.0.1:3000,http://127.0.0.1:5173"
            )
        )

        @property
        def cors_origin_list(self) -> list[str]:
            """Return parsed list of allowed CORS origins."""
            return [
                origin.strip()
                for origin in self.cors_origins.split(",")
                if origin.strip()
            ]

except ImportError:  # pragma: no cover - fallback when pydantic-settings is absent

    def _env_bool(name: str, default: bool) -> bool:
        raw = os.getenv(name)
        if raw is None or not raw.strip():
            return default
        return raw.strip().lower() in {"1", "true", "yes", "on"}

    class Settings(BaseModel):  # type: ignore[no-redef]
        """Runtime settings fallback when pydantic-settings is not installed."""

        app_name: str = Field(default_factory=lambda: os.getenv("APP_NAME", "ARGUS AI Backend"))
        app_env: str = Field(default_factory=lambda: os.getenv("APP_ENV", "development"))
        debug: bool = Field(default_factory=lambda: _env_bool("DEBUG", True))

        database_url: str = Field(
            default_factory=lambda: os.getenv("DATABASE_URL", "sqlite:///./argus_ai.db")
        )

        security_engine_mode: Literal["mock", "real"] = Field(
            default_factory=lambda: (
                "mock"
                if os.getenv("SECURITY_ENGINE_MODE", "real").strip().lower() == "mock"
                else "real"
            )
        )
        security_engine_fail_closed: bool = Field(
            default_factory=lambda: _env_bool("SECURITY_ENGINE_FAIL_CLOSED", True)
        )
        local_llm_enabled: bool = Field(
            default_factory=lambda: _env_bool("LOCAL_LLM_ENABLED", True)
        )

        cors_origins: str = Field(
            default_factory=lambda: os.getenv(
                "CORS_ORIGINS",
                "http://localhost:3000,http://localhost:5173,"
                "http://127.0.0.1:3000,http://127.0.0.1:5173",
            )
        )

        @property
        def cors_origin_list(self) -> list[str]:
            """Return parsed list of allowed CORS origins."""
            return [
                origin.strip()
                for origin in self.cors_origins.split(",")
                if origin.strip()
            ]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
