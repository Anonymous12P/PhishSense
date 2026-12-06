from functools import lru_cache
import json
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parents[2]
_VALID_ENVIRONMENTS = {"development", "test", "staging", "production"}
_VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
_DEFAULT_CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
]
_PLACEHOLDER_SECRET_MARKERS = ("replace-with", "change-me", "changeme", "secret")


class Settings(BaseSettings):
    app_name: str = "PhishSense API"
    app_version: str = "1.0.0"
    environment: str = "development"
    debug: bool = False
    log_level: str = "INFO"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    database_url: str | None = None
    secret_key: str | None = None
    algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=30, gt=0)
    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: list(_DEFAULT_CORS_ORIGINS)
    )
    cors_origin_regex: str | None = r"^(chrome-extension|extension)://[a-z]{32}$"
    cors_allow_credentials: bool = True
    model_path: str | None = None
    rate_limit_enabled: bool = True
    predict_rate_limit_per_minute: int = Field(default=30, ge=1)
    predict_max_concurrency: int = Field(default=4, ge=1)
    auth_rate_limit_per_minute: int = Field(default=30, ge=1)
    realtime_rate_limit_per_minute: int = Field(default=60, ge=1)
    realtime_cache_ttl_seconds: int = Field(default=300, ge=1)
    realtime_cache_max_entries: int = Field(default=256, ge=1)
    realtime_throttle_seconds: float = Field(default=1.0, ge=0.0)
    enable_docs: bool | None = None

    @property
    def docs_enabled(self) -> bool:
        """Enable OpenAPI/Swagger UI outside production unless explicitly toggled."""
        if self.enable_docs is not None:
            return self.enable_docs
        return self.environment != "production"

    model_config = SettingsConfigDict(
        env_file=(BACKEND_DIR / ".env", ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @field_validator("environment", mode="before")
    @classmethod
    def _validate_environment(cls, value: Any) -> str:
        normalized = str(value).strip().lower()
        if normalized not in _VALID_ENVIRONMENTS:
            allowed = ", ".join(sorted(_VALID_ENVIRONMENTS))
            raise ValueError(f"environment must be one of: {allowed}")
        return normalized

    @field_validator("debug", mode="before")
    @classmethod
    def _validate_debug(cls, value: Any) -> Any:
        # Windows toolchains sometimes export DEBUG=release globally.
        if isinstance(value, str) and value.strip().lower() == "release":
            return False
        return value

    @field_validator("log_level", mode="before")
    @classmethod
    def _validate_log_level(cls, value: Any) -> str:
        normalized = str(value).strip().upper()
        if normalized not in _VALID_LOG_LEVELS:
            allowed = ", ".join(sorted(_VALID_LOG_LEVELS))
            raise ValueError(f"log_level must be one of: {allowed}")
        return normalized

    @field_validator("database_url", "secret_key", "model_path", mode="before")
    @classmethod
    def _empty_to_none(cls, value: Any) -> str | None:
        if value is None:
            return None
        stripped = str(value).strip()
        return stripped or None

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _parse_cors_origins(cls, value: Any) -> list[str]:
        if value is None:
            return list(_DEFAULT_CORS_ORIGINS)
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return []
            if raw.startswith("["):
                parsed = json.loads(raw)
                if not isinstance(parsed, list):
                    raise ValueError("CORS_ORIGINS JSON value must be a list")
                items = parsed
            else:
                items = raw.split(",")
        elif isinstance(value, (list, tuple, set)):
            items = list(value)
        else:
            raise ValueError("cors_origins must be a list or comma-separated string")

        origins: list[str] = []
        for item in items:
            origin = str(item).strip().rstrip("/")
            if origin and origin not in origins:
                origins.append(origin)
        return origins

    def validate_startup(self) -> list[str]:
        """Validate critical runtime settings and return non-fatal warnings."""
        warnings: list[str] = []
        errors: list[str] = []

        if not self.database_url:
            message = "DATABASE_URL is not configured; database operations will fail."
            if self.environment == "production":
                errors.append(message)
            else:
                warnings.append(message)

        if not self.secret_key:
            message = "SECRET_KEY is not configured; JWT authentication will fail."
            if self.environment == "production":
                errors.append(message)
            else:
                warnings.append(message)
        else:
            lowered_secret = self.secret_key.lower()
            has_placeholder = any(
                marker in lowered_secret for marker in _PLACEHOLDER_SECRET_MARKERS
            )
            if len(self.secret_key) < 32 or has_placeholder:
                message = (
                    "SECRET_KEY is shorter than 32 characters or uses a placeholder value."
                )
                if self.environment == "production":
                    errors.append(message)
                else:
                    warnings.append(message)

        if "*" in self.cors_origins and self.cors_allow_credentials:
            warnings.append(
                "CORS_ORIGINS contains '*' with cors_allow_credentials=True; "
                "explicit origins are recommended."
            )

        if errors:
            raise RuntimeError("Invalid production configuration: " + " ".join(errors))

        return warnings


@lru_cache
def get_settings() -> Settings:
    return Settings()
