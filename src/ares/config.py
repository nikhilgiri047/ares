"""Configuration management for ARES."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings with environment variable support."""

    model_config = {"env_prefix": "ARES_"}

    # Server settings
    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8170, gt=0, lt=65536)
    debug: bool = Field(default=False)

    # Database
    database_path: Path = Field(default_factory=lambda: Path("ares.db"))

    # Security
    jwt_secret_key: str = Field(default_factory=lambda: os.urandom(32).hex())
    algorithm: str = Field(default="HS256")
    access_token_expire_minutes: int = Field(default=30)

    # Rate limiting
    rate_limit_requests: int = Field(default=100)
    rate_limit_window_seconds: int = Field(default=60)

    # Scanning settings
    max_scan_time_seconds: int = Field(default=300)
    max_scan_size_mb: int = Field(default=100)
    enable_dast: bool = Field(default=True)
    enable_sast: bool = Field(default=True)
    enable_deps: bool = Field(default=True)

    # AI/Remediation
    enable_ai_remediation: bool = Field(default=True)
    max_fix_tokens: int = Field(default=1000)

    # Paths
    static_path: Path = Field(default_factory=lambda: Path(__file__).parent / "static")

    @field_validator("database_path", mode="before")
    @classmethod
    def resolve_database_path(cls, v: Path | str) -> Path:
        """Resolve database path to absolute."""
        return Path(v).resolve()

    @field_validator("static_path", mode="before")
    @classmethod
    def resolve_static_path(cls, v: Path | str) -> Path:
        """Resolve static path to absolute."""
        return Path(v).resolve()


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()