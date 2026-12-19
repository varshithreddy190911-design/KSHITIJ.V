from typing import Literal

from pydantic import BaseModel, Field, field_validator

MessageType = Literal[
    "auto",
    "sms",
    "whatsapp",
    "email",
    "job_offer",
    "payment_request",
    "bank_kyc",
    "other",
]
RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "INCONCLUSIVE"]
SeverityLevel = Literal["LOW", "MEDIUM", "HIGH"]
ConfidenceLevel = Literal["LOW", "MEDIUM", "HIGH"]
AnalysisMode = Literal["mock", "ai"]

DEFAULT_MAX_MESSAGE_LENGTH = 10_000


class ScanRequest(BaseModel):
    """Validated input payload for POST /api/v1/scan."""

    message: str = Field(
        ...,
        description="Suspicious text message, email, job offer, or communication to inspect.",
    )
    language: str | None = Field(
        default="en",
        max_length=16,
        description="Optional ISO language code (e.g., en, hi, te).",
    )
    message_type: MessageType = Field(
        default="auto",
        description="Optional context hint describing where the message came from.",
    )
    consent: bool = Field(
        ...,
        description="Must be true confirming explicit user consent to analyze the submitted text.",
    )

    @field_validator("message")
    @classmethod
    def validate_message_content(cls, value: str) -> str:
        # Remove null bytes and trim outer whitespace; treat all content as untrusted data.
        cleaned = value.replace("\x00", "").strip()
        if not cleaned:
            raise ValueError("Message cannot be empty or contain only whitespace.")
        if len(cleaned) > DEFAULT_MAX_MESSAGE_LENGTH:
            raise ValueError(
                f"Message exceeds the maximum allowed length of {DEFAULT_MAX_MESSAGE_LENGTH} characters."
            )
        return cleaned

    @field_validator("language")
    @classmethod
    def normalize_language(cls, value: str | None) -> str | None:
        if value is None:
            return "en"
        normalized = value.strip().lower()
        return normalized or "en"

    @field_validator("consent")
    @classmethod
    def require_explicit_consent(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("Explicit user consent is required before analyzing a message.")
        return value


class DetectedTactic(BaseModel):
    """A psychological manipulation tactic identified as part of Scam DNA."""

    name: str
    severity: SeverityLevel
    explanation: str
    evidence: list[str] = Field(default_factory=list)


class EvidenceItem(BaseModel):
    """An exact suspicious phrase matched inside the submitted message."""

    text: str
    reason: str
    category: str
    start_index: int | None = None
    end_index: int | None = None


class ScanResponse(BaseModel):
    """Structured, consistent scan output shared by Mock and future AI providers."""

    analysis_mode: AnalysisMode
    provider: str = Field(description="Identifier of the backend engine that produced this result.")
    risk_score: int = Field(ge=0, le=100, description="Heuristic risk score (NOT a probability).")
    risk_level: RiskLevel
    risk_label: str = Field(
        description=(
            "Human-readable classification label: 'Few Indicators Detected' (0-29), "
            "'Suspicious' (30-59), 'High Risk' (60-100), or 'Inconclusive'."
        )
    )
    summary: str
    detected_tactics: list[DetectedTactic] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    suspicious_indicators: list[str] = Field(default_factory=list)
    missing_verification: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    confidence: ConfidenceLevel
    limitations: list[str] = Field(default_factory=list)
    prompt_injection_detected: bool = Field(
        default=False,
        description="True if the untrusted message contained instructions attempting to manipulate analysis.",
    )
    disclaimer: str = Field(
        default=(
            "This heuristic score is not a statistically calibrated probability and cannot "
            "guarantee that any message is safe. Always verify through official channels."
        )
    )
    crowdshield: "CrowdShieldScanMatch | None" = Field(
        default=None,
        description=(
            "Optional read-only CrowdShield community match summary (exact/similar). "
            "Never stores or contributes the submitted message."
        ),
    )


from app.schemas.crowdshield import CrowdShieldScanMatch  # noqa: E402

ScanResponse.model_rebuild()
