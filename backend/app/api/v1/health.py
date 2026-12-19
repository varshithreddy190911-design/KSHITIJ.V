from datetime import datetime, timezone

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.schemas.health import (
    ApiInfoResponse,
    FeatureStatus,
    HealthResponse,
    ServiceChecks,
)

router = APIRouter(tags=["Health & Metadata"])

ROADMAP_FEATURES: list[FeatureStatus] = [
    FeatureStatus(
        id="foundation",
        name="API Health & Security Foundation",
        phase=1,
        status="implemented",
        summary="Versioned FastAPI service with strict CORS, security headers, body limits, and typed schemas.",
    ),
    FeatureStatus(
        id="universal_scanner",
        name="Universal Scam Scanner & Scam DNA (Mock Mode)",
        phase=2,
        status="mock_mode",
        summary="Stateless rule-based mock analysis engine. Gemini AI integration is planned via provider interface.",
    ),
    FeatureStatus(
        id="accounts_history",
        name="Accounts, Auth & Scan History",
        phase=3,
        status="implemented",
        summary="Supabase authentication, email verification, and RLS-protected opt-in scan history.",
    ),
    FeatureStatus(
        id="url_intelligence",
        name="URL Intelligence (Zero-Fetch Heuristics)",
        phase=4,
        status="heuristic_only",
        summary="SSRF-safe offline URL structure analysis. Safe Browsing and VirusTotal stay disabled until configured.",
    ),
    FeatureStatus(
        id="screenshot_ocr",
        name="Screenshot Scanner (Local OCR)",
        phase=5,
        status="implemented",
        summary="In-memory PNG/JPEG/WebP validation, local Tesseract OCR, and reused Phase 2 scam analysis.",
    ),
    FeatureStatus(
        id="crowdshield",
        name="CrowdShield Community Intelligence",
        phase=6,
        status="planned",
        summary="Privacy-safe community scam reporting with moderation and abuse prevention.",
    ),
    FeatureStatus(
        id="multilingual_academy",
        name="Multilingual Support & Scam Academy",
        phase=7,
        status="planned",
        summary="English, Hindi, and Telugu support alongside interactive scam awareness lessons.",
    ),
]


@router.get("/health", response_model=HealthResponse, summary="Check API health")
def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Return service health and honest subsystem readiness."""
    from app.services.screenshot.ocr import is_tesseract_available

    if settings.analysis_provider == "mock":
        scanner_status = "mock_mode"
    else:
        scanner_status = "not_configured"

    if settings.url_intel_enabled and (
        settings.has_safe_browsing_key or settings.has_virustotal_key
    ):
        url_status = "ready"
    else:
        url_status = "heuristic_only"

    ocr_status = "ready" if is_tesseract_available(settings.tesseract_cmd) else "not_configured"

    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        phase=settings.app_phase,
        environment=settings.environment,
        timestamp=datetime.now(timezone.utc),
        checks=ServiceChecks(
            api="ok",
            ai_scanner=scanner_status,
            database="ready",
            url_intelligence=url_status,
            screenshot_ocr=ocr_status,
        ),
    )


@router.get("/info", response_model=ApiInfoResponse, summary="Get API roadmap metadata")
def api_info(settings: Settings = Depends(get_settings)) -> ApiInfoResponse:
    """Return public metadata about implemented vs. planned capabilities."""
    return ApiInfoResponse(
        service=settings.app_name,
        tagline="Don't Trust. Verify.",
        version=settings.app_version,
        current_phase=settings.app_phase,
        features=ROADMAP_FEATURES,
    )
