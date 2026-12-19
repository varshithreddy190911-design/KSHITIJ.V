import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.core.config import Settings, get_settings
from app.core.rate_limit import SlidingWindowRateLimiter
from app.schemas.scan import ScanRequest, ScanResponse
from app.services.analysis import ProviderNotConfiguredError, get_analysis_provider

logger = logging.getLogger("phishguard.scan")

router = APIRouter(tags=["Scam Scanner"])


def get_rate_limiter(request: Request) -> SlidingWindowRateLimiter:
    """Return the app-scoped rate limiter instance."""
    return request.app.state.scan_rate_limiter


from app.services.crowdshield.service import CrowdShieldService


def get_crowdshield_service(request: Request) -> CrowdShieldService:
    """Return the app-scoped CrowdShield service instance."""
    return request.app.state.crowdshield_service


@router.post(
    "/scan",
    response_model=ScanResponse,
    summary="Analyze a suspicious message (Mock Mode by default)",
    responses={
        413: {"description": "Request body too large."},
        422: {"description": "Validation error (e.g., empty message, missing consent, too long)."},
        429: {"description": "Rate limit exceeded."},
        503: {"description": "Configured AI provider is not yet available."},
    },
)
def scan_message(
    payload: ScanRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
    rate_limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
    crowdshield_service: CrowdShieldService = Depends(get_crowdshield_service),
) -> ScanResponse:
    """
    Stateless scam analysis endpoint.

    Security guarantees:
    - Requires explicit consent (`consent: true`).
    - Never logs or stores submitted message contents.
    - Never fetches or visits URLs contained in the message.
    - Treats all submitted text strictly as untrusted data.
    - Runs read-only CrowdShield matching automatically (never contributes or stores).
    """
    client_ip = request.client.host if request.client else "unknown"
    allowed, retry_after = rate_limiter.allow(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": "rate_limit_exceeded",
                "message": "Too many scan requests. Please wait before trying again.",
            },
            headers={"Retry-After": str(retry_after)},
        )

    if len(payload.message) > settings.max_scan_message_length:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "error": "message_too_long",
                "message": (
                    f"Message exceeds the configured limit of "
                    f"{settings.max_scan_message_length} characters."
                ),
            },
        )

    provider = get_analysis_provider(settings)
    try:
        result = provider.analyze(payload)
    except ProviderNotConfiguredError as exc:
        logger.warning("Scan provider unavailable: %s", provider.name)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error": "provider_not_configured",
                "message": str(exc),
            },
        ) from exc

    # Automatic read-only CrowdShield check (fail-open; never stores or contributes).
    cs_match = crowdshield_service.match_read_only(
        message=payload.message,
        analysis=result,
        fail_open=True,
    )
    result = result.model_copy(update={"crowdshield": cs_match})

    # Log only non-sensitive metadata — NEVER log payload.message!
    logger.info(
        "Scan completed mode=%s provider=%s risk_level=%s score=%d crowdshield=%s",
        result.analysis_mode,
        result.provider,
        result.risk_level,
        result.risk_score,
        cs_match.status,
    )
    return result
