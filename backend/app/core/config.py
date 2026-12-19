from functools import lru_cache
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "PhishGuard API"
    app_version: str = "0.4.0"
    app_phase: str = "Phase 4 — URL Intelligence (Heuristic Default)"
    environment: Literal["development", "staging", "production"] = "development"

    # Stored as comma-separated string in env so Pydantic Settings handles it cleanly.
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    max_request_size_bytes: int = 1_048_576  # 1 MB default limit

    # Analysis provider settings (default: offline rule-based mock engine)
    analysis_provider: Literal["mock", "gemini"] = "mock"
    max_scan_message_length: int = 10_000

    # Per-IP rate limiting for the scanner endpoint
    scan_rate_limit_requests: int = 30
    scan_rate_limit_window_seconds: int = 60

    # Future Gemini integration (backend-only; NEVER serialized to API responses)
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.5-flash"

    # Phase 4 URL Intelligence settings (external providers DISABLED by default)
    url_intel_enabled: bool = False
    max_url_length: int = 2048
    url_check_rate_limit_requests: int = 30
    url_check_rate_limit_window_seconds: int = 60
    google_safe_browsing_api_key: str | None = None
    virustotal_api_key: str | None = None

    @field_validator("max_request_size_bytes")
    @classmethod
    def validate_max_request_size(cls, value: int) -> int:
        if value <= 0 or value > 10_485_760:
            raise ValueError("max_request_size_bytes must be between 1 and 10485760 bytes.")
        return value

    @field_validator("max_scan_message_length")
    @classmethod
    def validate_max_scan_message_length(cls, value: int) -> int:
        if value < 100 or value > 50_000:
            raise ValueError("max_scan_message_length must be between 100 and 50000 characters.")
        return value

    @field_validator("max_url_length")
    @classmethod
    def validate_max_url_length(cls, value: int) -> int:
        if value < 32 or value > 8192:
            raise ValueError("max_url_length must be between 32 and 8192 characters.")
        return value

    @field_validator(
        "scan_rate_limit_requests",
        "scan_rate_limit_window_seconds",
        "url_check_rate_limit_requests",
        "url_check_rate_limit_window_seconds",
    )
    @classmethod
    def validate_positive_rate_limit(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("Rate limit settings must be positive integers.")
        return value

    @property
    def cors_origin_list(self) -> list[str]:
        origins = [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]
        if self.environment == "production" and "*" in origins:
            raise ValueError("Wildcard CORS origin '*' is not allowed in production.")
        return origins

    @property
    def docs_enabled(self) -> bool:
        return self.environment != "production"

    @property
    def has_gemini_key(self) -> bool:
        return bool(self.gemini_api_key and self.gemini_api_key.strip())

    @property
    def has_safe_browsing_key(self) -> bool:
        return bool(self.google_safe_browsing_api_key and self.google_safe_browsing_api_key.strip())

    @property
    def has_virustotal_key(self) -> bool:
        return bool(self.virustotal_api_key and self.virustotal_api_key.strip())


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
