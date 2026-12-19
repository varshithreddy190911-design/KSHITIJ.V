from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class ServiceChecks(BaseModel):
    """Status of individual backend subsystems."""

    api: Literal["ok"] = Field(description="FastAPI HTTP service status.")
    ai_scanner: Literal["planned_phase_2", "mock_mode", "not_configured", "ready"] = Field(
        description="Status of the scam scanner subsystem."
    )
    database: Literal["planned_phase_3", "not_configured", "ready"] = Field(
        description="Status of the Supabase/PostgreSQL database subsystem."
    )
    url_intelligence: Literal["planned_phase_4", "heuristic_only", "not_configured", "ready"] = Field(
        description="Status of URL threat intelligence integrations."
    )
    screenshot_ocr: Literal["planned_phase_5", "not_configured", "ready"] = Field(
        description="Status of screenshot OCR analysis."
    )


class HealthResponse(BaseModel):
    """Structured health check response."""

    status: Literal["ok"]
    service: str
    tagline: str = "Don't Trust. Verify."
    version: str
    phase: str
    environment: Literal["development", "staging", "production"]
    timestamp: datetime
    checks: ServiceChecks


class FeatureStatus(BaseModel):
    """Describes the honest implementation status of a PhishGuard capability."""

    id: str
    name: str
    phase: int
    status: Literal["implemented", "mock_mode", "heuristic_only", "planned"]
    summary: str


class ApiInfoResponse(BaseModel):
    """Public metadata about the PhishGuard API roadmap."""

    service: str
    tagline: str
    version: str
    current_phase: str
    features: list[FeatureStatus]
