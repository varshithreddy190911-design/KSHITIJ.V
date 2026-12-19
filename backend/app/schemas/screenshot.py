from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.scan import ScanResponse


class ScreenshotMetadata(BaseModel):
    """Sanitized metadata describing the validated uploaded screenshot."""

    format: Literal["PNG", "JPEG", "WEBP"]
    mime_type: Literal["image/png", "image/jpeg", "image/webp"]
    width: int
    height: int
    size_bytes: int


class OcrResult(BaseModel):
    """Outcome of local OCR text extraction."""

    extracted_text: str = Field(default="")
    character_count: int = Field(ge=0)
    engine: str = Field(description="Local OCR provider identifier.")
    language_requested: str
    language_used: str
    ocr_succeeded: bool = Field(
        description="True only when meaningful readable text was extracted."
    )
    warnings: list[str] = Field(default_factory=list)


from app.schemas.crowdshield import CrowdShieldContributionResult


class ScreenshotScanResponse(BaseModel):
    """Combined OCR extraction + reused Phase 2 scam analysis response."""

    analysis_source: Literal["ocr_extracted_text"] = "ocr_extracted_text"
    external_ai_used: bool = False
    screenshot: ScreenshotMetadata
    ocr: OcrResult
    analysis: ScanResponse | None = Field(
        default=None,
        description="Null when OCR could not extract readable text from the screenshot.",
    )
    crowdshield_contribution: CrowdShieldContributionResult | None = Field(
        default=None,
        description=(
            "Private confirmation returned ONLY when the authenticated user explicitly opted in "
            "with community_consent=true during this request (server-attested OCR provenance)."
        ),
    )
    retention_notice: str = Field(
        default=(
            "Your screenshot was uploaded to the PhishGuard backend server and processed "
            "locally in memory on that server (not on your device). The original image is "
            "not stored, logged, or sent to third-party OCR or AI services."
        )
    )
