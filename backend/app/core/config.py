"""Centralized application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Resolve project directories relative to this file:
# backend/app/core/config.py -> parents[3] is repository root
REPO_ROOT: Path = Path(__file__).resolve().parents[3]
DEFAULT_STORAGE_DIR: Path = REPO_ROOT / "storage"
DEFAULT_EVIDENCE_DIR: Path = DEFAULT_STORAGE_DIR / "evidence"
DEFAULT_DATABASE_DIR: Path = DEFAULT_STORAGE_DIR / "database"
DEFAULT_DATABASE_PATH: Path = DEFAULT_DATABASE_DIR / "forensics.db"


class Settings(BaseSettings):
    """Application settings with safe local defaults for Stage 0."""

    model_config = SettingsConfigDict(
        env_file=str(REPO_ROOT / "backend" / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Evidence-Grounded AI Digital Forensics"
    app_version: str = "0.1.0"
    app_stage: str = "Stage 0 Foundation"
    environment: str = "development"

    database_url: str = Field(
        default_factory=lambda: f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}"
    )
    evidence_storage_dir: Path = Field(default=DEFAULT_EVIDENCE_DIR)

    max_upload_size_mb: int = Field(default=10, ge=1, le=200)
    allowed_extensions: tuple[str, ...] = (".csv", ".json")
    hash_algorithm: str = "SHA-256"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    @property
    def max_upload_size_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024

    @property
    def cors_origin_list(self) -> List[str]:
        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    settings = Settings()
    # Ensure storage directories exist at startup
    settings.evidence_storage_dir.mkdir(parents=True, exist_ok=True)
    if settings.database_url.startswith("sqlite:///"):
        db_file = settings.database_url.removeprefix("sqlite:///")
        if db_file and db_file != ":memory:":
            Path(db_file).parent.mkdir(parents=True, exist_ok=True)
    return settings
