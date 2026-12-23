"""Application configuration powered by Pydantic Settings.

Centralizes environment variables for security secrets, database connections
(SQLite for local development and PostgreSQL for production), upload guardrails,
rate limits, and machine learning artifact paths.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DEV_SECRET = "dev-only-insecure-secret-key-change-before-production-deployment-0001"
DEFAULT_DEV_CSRF_SECRET = "dev-only-insecure-csrf-key-change-before-production-deployment-0002"
PLACEHOLDER_PREFIXES = ("replace-with-", "changeme", "dev-only-insecure-")


class Settings(BaseSettings):
    """Typed, validated configuration loaded from environment variables and .env."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    # Application Identity & Runtime
    APP_NAME: str = "Intelligent Email Spam and Phishing Detection System"
    APP_ENV: Literal["development", "test", "staging", "production"] = "development"
    DEBUG: bool = False
    HOST: str = "127.0.0.1"
    PORT: int = Field(default=8000, ge=1, le=65535)

    # Security & Session Configuration
    SECRET_KEY: str = DEFAULT_DEV_SECRET
    CSRF_SECRET_KEY: str = DEFAULT_DEV_CSRF_SECRET
    SESSION_COOKIE_NAME: str = "espd_session"
    SESSION_MAX_AGE_SECONDS: int = Field(default=28800, ge=300, le=604800)
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"

    # Database Configuration (SQLite local default; PostgreSQL compatible)
    DATABASE_URL: str = f"sqlite:///{(BASE_DIR / 'espd_local.db').as_posix()}"
    DB_POOL_SIZE: int = Field(default=10, ge=1, le=100)
    DB_MAX_OVERFLOW: int = Field(default=20, ge=0, le=100)

    # Untrusted Input & Upload Guardrails
    MAX_EML_UPLOAD_BYTES: int = Field(default=5 * 1024 * 1024, ge=1024, le=25 * 1024 * 1024)
    MAX_RAW_EMAIL_CHARS: int = Field(default=200_000, ge=1000, le=2_000_000)
    MAX_MIME_PARTS: int = Field(default=64, ge=4, le=512)
    MAX_ANALYSIS_URLS: int = Field(default=100, ge=1, le=500)

    # Machine Learning & Data Paths
    MODEL_DIR: str = str(BASE_DIR / "models")
    ACTIVE_SPAM_MODEL: str = "logistic_regression"
    DATA_DIR: str = str(BASE_DIR / "data")
    NLTK_DATA_DIR: str = str(BASE_DIR / "data" / "nltk_data")

    # Sliding-Window Rate Limiting
    AUTH_RATE_LIMIT_MAX_REQUESTS: int = Field(default=15, ge=1, le=500)
    AUTH_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=300, ge=10, le=3600)
    ANALYSIS_RATE_LIMIT_MAX_REQUESTS: int = Field(default=60, ge=1, le=1000)
    ANALYSIS_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=60, ge=10, le=3600)

    # Optional CLI Bootstrap Admin Defaults
    SEED_ADMIN_EMAIL: str = "admin@sentinelmail.local"
    SEED_ADMIN_USERNAME: str = "secadmin"
    SEED_ADMIN_PASSWORD: str = "ChangeMe!StrongPass2026"

    @field_validator("SECRET_KEY", "CSRF_SECRET_KEY")
    @classmethod
    def validate_minimum_secret_length(cls, value: str) -> str:
        # Short HMAC keys weaken cookie and CSRF token signatures against brute force.
        if len(value.strip()) < 32:
            raise ValueError("Cryptographic secrets must be at least 32 characters long.")
        return value

    @model_validator(mode="after")
    def enforce_production_security_guards(self) -> "Settings":
        # Fail fast in production if placeholder or development keys are still active.
        if self.APP_ENV == "production":
            for key_name, key_val in (
                ("SECRET_KEY", self.SECRET_KEY),
                ("CSRF_SECRET_KEY", self.CSRF_SECRET_KEY),
            ):
                if key_val.startswith(PLACEHOLDER_PREFIXES):
                    raise ValueError(
                        f"{key_name} cannot use a development or placeholder value when APP_ENV='production'."
                    )
            if self.DEBUG:
                raise ValueError("DEBUG must be false when APP_ENV='production'.")
        return self

    @property
    def is_sqlite(self) -> bool:
        return self.DATABASE_URL.startswith("sqlite")

    @property
    def model_dir_path(self) -> Path:
        path = Path(self.MODEL_DIR)
        return path if path.is_absolute() else (BASE_DIR / path).resolve()

    @property
    def data_dir_path(self) -> Path:
        path = Path(self.DATA_DIR)
        return path if path.is_absolute() else (BASE_DIR / path).resolve()

    @property
    def nltk_data_path(self) -> Path:
        path = Path(self.NLTK_DATA_DIR)
        return path if path.is_absolute() else (BASE_DIR / path).resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance; call get_settings.cache_clear() in tests when overriding env."""
    return Settings()
