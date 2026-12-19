import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.core.config import Settings, get_settings
from app.core.rate_limit import SlidingWindowRateLimiter
from app.schemas.url import UrlCheckRequest, UrlCheckResponse
from app.services.url_intel import UnsafeUrlError, analyze_url

logger = logging.getLogger("phishguard.url_check")

router = APIRouter(tags=["URL Intelligence"])


def get_url_rate_limiter(request: Request) -> SlidingWindowRateLimiter:
    """Return the app-scoped URL checker rate limiter."""
    return request.app.state.url_rate_limiter


@router.post(
    "/url-check",
    response_model=UrlCheckResponse,
    summary="Inspect a suspicious URL safely without fetching it",
    responses={
        400: {"description": "Unsafe scheme or malformed URL."},
        413: {"description": "Request body too large."},
        422: {"description": "Validation error (empty URL, too long, control chars, or missing consent)."},
        429: {"description": "Rate limit exceeded."},
    },
)
def check_url(
    payload: UrlCheckRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
    rate_limiter: SlidingWindowRateLimiter = Depends(get_url_rate_limiter),
) -> UrlCheckResponse:
    """
    Stateless, zero-fetch URL Intelligence endpoint.

    Security guarantees:
    - Never visits, opens, resolves DNS, or follows redirects for the submitted URL.
    - Requires explicit consent for analysis (`consent: true`).
    - Requires a separate consent (`external_lookup_consent: true`) before sending URLs
      to external threat-intelligence providers (which are also disabled by default).
    - Redacts credentials and sensitive query parameters before logging.
    """
    client_ip = request.client.host if request.client else "unknown"
    allowed, retry_after = rate_limiter.allow(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": "rate_limit_exceeded",
                "message": "Too many URL check requests. Please wait before trying again.",
            },
            headers={"Retry-After": str(retry_after)},
        )

    if len(payload.url) > settings.max_url_length:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "error": "url_too_long",
                "message": f"URL exceeds the configured limit of {settings.max_url_length} characters.",
            },
        )

    try:
        response, info = analyze_url(payload, settings)
    except UnsafeUrlError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": "unsafe_or_invalid_url",
                "message": str(exc),
            },
        ) from exc

    # Log ONLY redacted URL metadata — never credentials or sensitive query params.
    logger.info(
        "URL check completed mode=%s risk_level=%s score=%d host=%s target=%s",
        response.analysis_mode,
        response.risk_level,
        response.risk_score,
        info.hostname,
        info.redacted_for_log,
    )
    return response
