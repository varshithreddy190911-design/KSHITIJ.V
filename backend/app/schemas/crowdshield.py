from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "INCONCLUSIVE"]
DEFAULT_MAX_MESSAGE_LENGTH = 10_000

CrowdShieldMatchStatus = Literal["matched", "no_match", "unavailable"]
CrowdShieldMatchType = Literal["new", "exact", "similar"]
CrowdShieldSourceType = Literal["text_scan", "screenshot_ocr"]

ALLOWED_SCAM_CATEGORIES = (
    "job_scam",
    "bank_kyc",
    "impersonation",
    "credential_theft",
    "advance_fee",
    "payment_fraud",
    "authority_scam",
    "reward_lure",
    "malware_install",
    "malicious_link",
    "social_engineering",
    "urgency",
    "scarcity",
    "emotional_manipulation",
    "social_proof",
    "threat",
    "secrecy",
    "general",
)


class ImpactMetric(BaseModel):
    """Per-question Community Impact metric with independent privacy suppression."""

    yes_count: int | None = None
    no_count: int | None = None
    answered_count: int | None = None
    percentage: float | None = None
    suppressed: bool = Field(
        default=True,
        description="True when fewer than 2 responses exist for this specific question.",
    )


class CrowdShieldImpactStats(BaseModel):
    """All three Community Impact metrics with independent per-question denominators."""

    warning_helpful: ImpactMetric
    helped_recognize_scam: ImpactMetric
    avoided_suspicious_action: ImpactMetric


class CrowdShieldScanMatch(BaseModel):
    """
    Privacy-safe read-only CrowdShield match summary attached to scan responses.

    NEVER exposes raw message text, screenshots, reporter identities, exact HMAC
    fingerprints, internal similarity templates, or single-user (<2 distinct) clusters.
    """

    status: CrowdShieldMatchStatus
    match_type: Literal["exact", "similar"] | None = None
    similarity_score: float | None = Field(default=None, ge=0.0, le=1.0)
    cluster_id: UUID | None = None
    scam_category: str | None = None
    risk_level: RiskLevel | None = None
    tactic_names: list[str] = Field(default_factory=list)
    total_reports: int | None = None
    distinct_users: int | None = None
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    impact: CrowdShieldImpactStats | None = None
    note: str | None = None


class CrowdShieldContributionResult(BaseModel):
    """Private confirmation returned ONLY to the authenticated contributor."""

    cluster_id: UUID
    match_type: CrowdShieldMatchType
    report_recorded: bool
    is_new_distinct_user: bool
    source_type: CrowdShieldSourceType
    scam_category: str
    risk_level: RiskLevel
    tactic_names: list[str] = Field(default_factory=list)
    total_reports: int
    distinct_users: int
    first_seen_at: datetime
    last_seen_at: datetime
    visible_publicly: bool = Field(
        description="True only once distinct_users reaches the public privacy threshold (>= 2)."
    )
    note: str


class CrowdShieldMatchRequest(BaseModel):
    """Input for POST /api/v1/crowdshield/match (read-only lookup)."""

    message: str = Field(..., min_length=1)

    @field_validator("message")
    @classmethod
    def validate_message(cls, value: str) -> str:
        cleaned = value.replace("\x00", "").strip()
        if not cleaned:
            raise ValueError("Message cannot be empty.")
        if len(cleaned) > DEFAULT_MAX_MESSAGE_LENGTH:
            raise ValueError(f"Message exceeds {DEFAULT_MAX_MESSAGE_LENGTH} characters.")
        return cleaned


class CrowdShieldContributeRequest(BaseModel):
    """
    Input for POST /api/v1/crowdshield/contribute (text scans ONLY).

    Screenshot OCR contributions MUST use the atomic inline POST /api/v1/screenshot-scan
    endpoint with community_consent=true so OCR provenance is server-attested.
    """

    message: str = Field(..., min_length=1)
    language: str | None = Field(default="en", max_length=16)
    community_consent: bool = Field(
        ...,
        description="Separate explicit consent required before contributing an anonymized pattern.",
    )
    source_type: Literal["text_scan"] = Field(
        default="text_scan",
        description=(
            "Only 'text_scan' is accepted here. Screenshot OCR contributions must use "
            "POST /api/v1/screenshot-scan with community_consent=true for trustworthy provenance."
        ),
    )

    @field_validator("message")
    @classmethod
    def validate_message(cls, value: str) -> str:
        cleaned = value.replace("\x00", "").strip()
        if not cleaned:
            raise ValueError("Message cannot be empty.")
        if len(cleaned) > DEFAULT_MAX_MESSAGE_LENGTH:
            raise ValueError(f"Message exceeds {DEFAULT_MAX_MESSAGE_LENGTH} characters.")
        return cleaned

    @field_validator("community_consent")
    @classmethod
    def require_community_consent(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError(
                "Explicit community contribution consent is required before sharing an anonymized pattern."
            )
        return value


class CrowdShieldFeedbackRequest(BaseModel):
    """Input for POST /api/v1/crowdshield/feedback (one updatable row per user per cluster)."""

    cluster_id: UUID
    warning_helpful: bool | None = None
    helped_recognize_scam: bool | None = None
    avoided_suspicious_action: bool | None = None


class CrowdShieldFeedbackResponse(BaseModel):
    """Confirmation returned after upserting a user's own Community Impact feedback."""

    cluster_id: UUID
    warning_helpful: bool | None = None
    helped_recognize_scam: bool | None = None
    avoided_suspicious_action: bool | None = None
    updated_at: datetime


class CategoryStat(BaseModel):
    category: str
    pattern_count: int
    report_count: int


class TacticStat(BaseModel):
    tactic: str
    pattern_count: int


class CrowdShieldStatsResponse(BaseModel):
    """Public k-anonymous aggregate CrowdShield statistics (>= 2 distinct users)."""

    min_distinct_users_threshold: int = Field(ge=2)
    active_patterns: int
    total_reports: int
    distinct_contributors: int
    top_categories: list[CategoryStat] = Field(default_factory=list)
    top_tactics: list[TacticStat] = Field(default_factory=list)
    impact: CrowdShieldImpactStats


class CrowdShieldClusterSummary(BaseModel):
    """Public anonymized scam pattern card (>= 2 distinct users, NO raw text or hashes)."""

    cluster_id: UUID
    scam_category: str
    risk_level: RiskLevel
    tactic_names: list[str] = Field(default_factory=list)
    total_reports: int
    distinct_users: int
    first_seen_at: datetime
    last_seen_at: datetime
    impact: CrowdShieldImpactStats


class CrowdShieldClusterListResponse(BaseModel):
    """Paginated public list of anonymized scam patterns."""

    min_distinct_users_threshold: int = Field(ge=2)
    limit: int
    offset: int
    items: list[CrowdShieldClusterSummary] = Field(default_factory=list)


class CrowdShieldDeleteContributionsResponse(BaseModel):
    """Summary returned after deleting the authenticated user's own contributions."""

    reports_deleted: int
    feedback_deleted: int
    clusters_affected: int
    clusters_removed: int
