from uuid import UUID

from app.core.config import Settings
from app.schemas.crowdshield import CrowdShieldContributionResult
from app.schemas.scan import ScanRequest, ScanResponse
from app.schemas.screenshot import ScreenshotScanResponse
from app.services.analysis import get_analysis_provider
from app.services.analysis.mock_provider import MockRuleAnalysisProvider
from app.services.crowdshield.service import CrowdShieldService
from app.services.screenshot.ocr.base import OcrProvider
from app.services.screenshot.validator import validate_screenshot_bytes


def scan_screenshot(
    data: bytes,
    *,
    filename: str | None,
    declared_content_type: str | None,
    language: str,
    consent: bool,
    external_ai_consent: bool,
    settings: Settings,
    ocr_provider: OcrProvider,
    crowdshield_service: CrowdShieldService | None = None,
    community_consent: bool = False,
    contributor_user_id: UUID | None = None,
) -> ScreenshotScanResponse:
    """
    Validate image in memory, run local OCR, and analyze extracted text using
    the existing Phase 2 scam detection engine (no duplicated analysis logic).

    Privacy & provenance rules:
      - Never send OCR-extracted text to an external AI provider (e.g. Gemini)
        unless `external_ai_consent` is explicitly True.
      - Without `external_ai_consent`, ALWAYS route to the local offline
        MockRuleAnalysisProvider (never silently fall back to an external service).
      - Automatic CrowdShield matching is read-only (fail-open; never stores).
      - Inline CrowdShield contribution uses THIS request's server-side OCR text
        directly (trustworthy `source_type='screenshot_ocr'`), requires BOTH
        `community_consent=True` AND a verified `contributor_user_id`, and NEVER
        persists the original screenshot.
    """
    validated = validate_screenshot_bytes(
        data,
        filename=filename,
        declared_content_type=declared_content_type,
        max_bytes=settings.max_screenshot_upload_bytes,
        max_dimension=settings.max_screenshot_dimension,
        max_pixels=settings.max_screenshot_pixels,
    )

    ocr_result = ocr_provider.extract_text(validated.image, language=language)

    analysis: ScanResponse | None = None
    external_ai_used = False
    contribution: CrowdShieldContributionResult | None = None

    if ocr_result.ocr_succeeded:
        # Respect the max length enforced by ScanRequest without crashing on huge OCR dumps.
        text_for_scan = ocr_result.extracted_text[: settings.max_scan_message_length].strip()
        if text_for_scan:
            scan_req = ScanRequest(
                message=text_for_scan,
                language=ocr_result.language_used if ocr_result.language_used != "eng" else "en",
                message_type="other",
                consent=consent,
            )

            # Enforce strict external AI consent gate: NEVER send OCR text externally without opt-in.
            if external_ai_consent and settings.analysis_provider == "gemini":
                provider = get_analysis_provider(settings)
                analysis = provider.analyze(scan_req)
                external_ai_used = provider.mode == "ai"
            else:
                analysis = MockRuleAnalysisProvider().analyze(scan_req)
                external_ai_used = False

            # Clearly mark OCR provenance & limitations.
            ocr_limitations = [
                "Analysis was performed on OCR-extracted text from your screenshot — OCR typos or missed words can affect detection accuracy.",
            ]
            if len(ocr_result.extracted_text) > settings.max_scan_message_length:
                ocr_limitations.append(
                    f"Extracted text was truncated to {settings.max_scan_message_length:,} characters for scam analysis."
                )
            if settings.analysis_provider == "gemini" and not external_ai_consent:
                ocr_limitations.append(
                    "External AI consent was not granted, so OCR text was analyzed strictly offline using Mock Mode rules."
                )

            # Automatic read-only CrowdShield match (fail-open; never stores).
            cs_match = None
            if crowdshield_service is not None:
                cs_match = crowdshield_service.match_read_only(
                    message=text_for_scan,
                    analysis=analysis,
                    fail_open=True,
                )

            analysis = analysis.model_copy(
                update={
                    "limitations": [*ocr_limitations, *analysis.limitations],
                    "crowdshield": cs_match,
                }
            )

            # Server-attested inline screenshot OCR contribution (ONLY with explicit consent + verified JWT).
            if (
                community_consent
                and contributor_user_id is not None
                and crowdshield_service is not None
            ):
                contribution = crowdshield_service.contribute(
                    user_id=contributor_user_id,
                    message=text_for_scan,
                    analysis=analysis,
                    source_type="screenshot_ocr",
                    community_consent=True,
                )

    return ScreenshotScanResponse(
        analysis_source="ocr_extracted_text",
        external_ai_used=external_ai_used,
        screenshot=validated.metadata,
        ocr=ocr_result,
        analysis=analysis,
        crowdshield_contribution=contribution,
    )
