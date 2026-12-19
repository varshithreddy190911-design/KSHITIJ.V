from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.schemas.scan import RiskLevel, SeverityLevel

DEFAULT_MAX_URL_LENGTH = 2048

ThreatIntelStatus = Literal[
    "disabled",
    "unconfigured",
    "consent_required",
    "skipped_private_target",
    "clean",
    "flagged",
    "error",
]
UrlAnalysisMode = Literal["heuristic_only", "hybrid"]


class UrlCheckRequest(BaseModel):
    """Validated input payload for POST /api/v1/url-check."""

    url: str = Field(
        ...,
        description="Suspicious HTTP/HTTPS URL to inspect structurally without fetching it.",
    )
    consent: bool = Field(
        ...,
        description="Must be true confirming consent for PhishGuard heuristic inspection.",
    )
    external_lookup_consent: bool = Field(
        default=False,
        description=(
            "Separate optional consent required before sending the submitted URL to "
            "third-party threat-intelligence providers (Google Safe Browsing, VirusTotal)."
        ),
    )

    @field_validator("url")
    @classmethod
    def validate_raw_url(cls, value: str) -> str:
        # Reject null bytes, CR/LF, and ASCII control characters before parsing.
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("URL must not contain control characters, newlines, or null bytes.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL cannot be empty.")
        if len(cleaned) > DEFAULT_MAX_URL_LENGTH:
            raise ValueError(
                f"URL exceeds the maximum allowed length of {DEFAULT_MAX_URL_LENGTH} characters."
            )
        return cleaned

    @field_validator("consent")
    @classmethod
    def require_analysis_consent(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("Explicit consent is required before analyzing a URL.")
        return value


class UrlComponents(BaseModel):
    """Parsed URL anatomy returned without ever resolving DNS or fetching the URL."""

    scheme: str
    hostname: str
    port: int | None = None
    path: str
    query_param_count: int = 0
    has_fragment: bool = False
    has_userinfo: bool = False
    is_https: bool = False
    is_ip_literal: bool = False
    is_private_or_reserved_ip: bool = False
    is_punycode: bool = False
    has_non_ascii_host: bool = False
    subdomain_depth: int = 0
    is_shortener: bool = False
    url_length: int = 0


class UrlIndicator(BaseModel):
    """A single explainable structural or security indicator detected offline."""

    id: str
    title: str
    severity: SeverityLevel
    category: str
    evidence: str
    explanation: str


class ThreatIntelProviderResult(BaseModel):
    """Result from one optional backend-only external threat-intelligence provider."""

    provider: Literal["google_safe_browsing", "virustotal"]
    display_name: str
    status: ThreatIntelStatus
    summary: str
    details: list[str] = Field(default_factory=list)


class UrlCheckResponse(BaseModel):
    """Structured response strictly separating offline heuristics from external threat intel."""

    submitted_url: str
    defanged_url: str
    analysis_mode: UrlAnalysisMode
    risk_score: int = Field(ge=0, le=100, description="Heuristic score (NOT a probability).")
    risk_level: RiskLevel
    risk_label: str
    summary: str
    components: UrlComponents
    indicators: list[UrlIndicator] = Field(default_factory=list)
    threat_intelligence: list[ThreatIntelProviderResult] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    disclaimer: str = Field(
        default=(
            "This heuristic score is not a statistically calibrated probability. "
            "No threats detected does NOT guarantee a URL is safe. Never click untrusted links."
        )
    )
