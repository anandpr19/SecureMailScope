"""Application configuration.

All values are overridable via environment variables (prefix ``SMS_``) or a
local ``.env`` file. Nothing here reaches out to an external service.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SMS_",
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SecureMailScope"
    tool_version: str = "0.1.0"
    environment: str = "local"

    storage_dir: Path = Field(default=REPO_ROOT / "var" / "captures")
    report_dir: Path = Field(default=REPO_ROOT / "var" / "reports")
    rules_dir: Path = Field(default=REPO_ROOT / "rules")

    max_upload_bytes: int = 200 * 1024 * 1024
    allowed_extensions: tuple[str, ...] = (".pcap", ".pcapng", ".cap")
    max_packets_per_capture: int = 500_000
    max_sessions_per_capture: int = 20_000
    max_stream_bytes_per_direction: int = 4 * 1024 * 1024
    capture_retention_days: int = 30

    database_url: str = "sqlite+pysqlite:///./var/securemailscope.db"

    job_backend: str = "inline"
    redis_url: str = "redis://localhost:6379/0"
    rq_queue_name: str = "securemailscope"
    job_timeout_seconds: int = 1800

    feature_schema_version: str = "1.1.0"
    anomaly_min_sessions: int = 12
    anomaly_random_seed: int = 20260101
    anomaly_contamination: float = 0.15

    enable_tshark: bool = False
    tshark_path: str = "tshark"
    enable_keylog_decryption: bool = False

    cors_origins: tuple[str, ...] = ("http://localhost:3000", "http://127.0.0.1:3000")

    @field_validator("job_backend")
    @classmethod
    def _validate_backend(cls, value: str) -> str:
        allowed = {"inline", "rq"}
        if value not in allowed:
            raise ValueError(f"job_backend must be one of {sorted(allowed)}")
        return value

    @field_validator("allowed_extensions", "cors_origins", mode="before")
    @classmethod
    def _split_csv(cls, value: object) -> object:
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        return value

    def ensure_directories(self) -> None:
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.report_dir.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
