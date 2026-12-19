import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.core.auth import AuthenticatedUser, require_authenticated_user
from app.core.config import Settings, get_settings
from app.core.rate_limit import SlidingWindowRateLimiter
from app.schemas.crowdshield import (
    CrowdShieldClusterListResponse,
    CrowdShieldContributeRequest,
    CrowdShieldContributionResult,
    CrowdShieldDeleteContributionsResponse,
    CrowdShieldFeedbackRequest,
    CrowdShieldFeedbackResponse,
    CrowdShieldMatchRequest,
    CrowdShieldScanMatch,
    CrowdShieldStatsResponse,
)
from app.schemas.scan import ScanRequest
from app.services.analysis import ProviderNotConfiguredError, get_analysis_provider
from app.services.crowdshield.repository import (
    CrowdShieldConflictError,
    CrowdShieldInvalidOperationError,
    CrowdShieldNotConfiguredError,
    CrowdShieldNotFoundError,
    CrowdShieldUnavailableError,
)
from app.services.crowdshield.service import CrowdShieldService

logger = logging.getLogger("phishguard.crowdshield.api")

router = APIRouter(prefix="/crowdshield", tags=["CrowdShield"])


def get_crowdshield_service(request: Request) -> CrowdShieldService:
    return request.app.state.crowdshield_service


def get_read_limiter(request: Request) -> SlidingWindowRateLimiter:
    return request.app.state.crowdshield_read_rate_limiter


def get_write_limiter(request: Request) -> SlidingWindowRateLimiter:
    return request.app.state.crowdshield_write_rate_limiter


def _enforce_rate_limit(limiter: SlidingWindowRateLimiter, key: str) -> None:
    allowed, retry_after = limiter.allow(key)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": "rate_limit_exceeded",
                "message": "Too many CrowdShield requests. Please wait before trying again.",
            },
            headers={"Retry-After": str(retry_after)},
        )


def _map_crowdshield_error(exc: Exception) -> HTTPException:
    if isinstance(exc, CrowdShieldNotConfiguredError):
        return HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "crowdshield_not_configured", "message": str(exc)},
        )
    if isinstance(exc, CrowdShieldNotFoundError):
        return HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "cluster_not_found", "message": str(exc)},
        )
    if isinstance(exc, CrowdShieldConflictError):
        return HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": "crowdshield_conflict", "message": str(exc)},
        )
    if isinstance(exc, CrowdShieldInvalidOperationError):
        return HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"error": "invalid_crowdshield_operation", "message": str(exc)},
        )
    if isinstance(exc, CrowdShieldUnavailableError):
        return HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "crowdshield_unavailable", "message": str(exc)},
        )
    raise exc


@router.post(
    "/match",
    response_model=CrowdShieldScanMatch,
    summary="Read-only exact and similar CrowdShield match lookup",
)
def match_message(
    payload: CrowdShieldMatchRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
    service: CrowdShieldService = Depends(get_crowdshield_service),
    limiter: SlidingWindowRateLimiter = Depends(get_read_limiter),
) -> CrowdShieldScanMatch:
    """
    Checks whether a message matches an existing corroborated community pattern
    (>= 2 distinct users). Read-only: never stores or contributes submitted text.
    """
    client_ip = request.client.host if request.client else "unknown"
    _enforce_rate_limit(limiter, f"ip:{client_ip}")

    if not service.is_ready:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error": "crowdshield_not_configured",
                "message": "CrowdShield is disabled or not configured on this server.",
            },
        )

    provider = get_analysis_provider(settings)
    try:
        analysis = provider.analyze(ScanRequest(message=payload.message, consent=True))
    except ProviderNotConfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "provider_not_configured", "message": str(exc)},
        ) from exc

    try:
        result = service.match_read_only(message=payload.message, analysis=analysis, fail_open=False)
    except Exception as exc:
        raise _map_crowdshield_error(exc) from exc

    logger.info("CrowdShield match status=%s match_type=%s", result.status, result.match_type)
    return result


@router.post(
    "/contribute",
    response_model=CrowdShieldContributionResult,
    summary="Contribute an anonymized text-scan pattern (JWT + explicit consent required)",
)
def contribute_text_scan(
    payload: CrowdShieldContributeRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_authenticated_user),
    settings: Settings = Depends(get_settings),
    service: CrowdShieldService = Depends(get_crowdshield_service),
    limiter: SlidingWindowRateLimiter = Depends(get_write_limiter),
) -> CrowdShieldContributionResult:
    """
    Contributes an opaque keyed-HMAC pattern from a text scan.

    - Server ALWAYS runs fresh scam analysis (never trusts client scores or tactics).
    - Only accepts `source_type='text_scan'`. Screenshot OCR contributions MUST use
      the atomic inline `POST /api/v1/screenshot-scan` flow with `community_consent=true`.
    - Never persists raw messages, scrubbed templates, or reporter identities publicly.
    """
    client_ip = request.client.host if request.client else "unknown"
    _enforce_rate_limit(limiter, f"user:{user.user_id}")
    _enforce_rate_limit(limiter, f"ip:{client_ip}")

    if not service.is_ready:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error": "crowdshield_not_configured",
                "message": "CrowdShield is disabled or not configured on this server.",
            },
        )

    provider = get_analysis_provider(settings)
    try:
        analysis = provider.analyze(
            ScanRequest(
                message=payload.message,
                language=payload.language or "en",
                consent=True,
            )
        )
    except ProviderNotConfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "provider_not_configured", "message": str(exc)},
        ) from exc

    try:
        return service.contribute(
            user_id=user.user_id,
            message=payload.message,
            analysis=analysis,
            source_type="text_scan",
            community_consent=payload.community_consent,
        )
    except Exception as exc:
        raise _map_crowdshield_error(exc) from exc


@router.post(
    "/feedback",
    response_model=CrowdShieldFeedbackResponse,
    summary="Submit or update Community Impact feedback (JWT required, deduplicated per user/cluster)",
)
def submit_feedback(
    payload: CrowdShieldFeedbackRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_authenticated_user),
    service: CrowdShieldService = Depends(get_crowdshield_service),
    limiter: SlidingWindowRateLimiter = Depends(get_write_limiter),
) -> CrowdShieldFeedbackResponse:
    if (
        payload.warning_helpful is None
        and payload.helped_recognize_scam is None
        and payload.avoided_suspicious_action is None
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "error": "empty_feedback",
                "message": "Provide at least one feedback answer.",
            },
        )

    client_ip = request.client.host if request.client else "unknown"
    _enforce_rate_limit(limiter, f"user:{user.user_id}")
    _enforce_rate_limit(limiter, f"ip:{client_ip}")

    try:
        return service.submit_feedback(
            user_id=user.user_id,
            cluster_id=payload.cluster_id,
            warning_helpful=payload.warning_helpful,
            helped_recognize_scam=payload.helped_recognize_scam,
            avoided_suspicious_action=payload.avoided_suspicious_action,
        )
    except Exception as exc:
        raise _map_crowdshield_error(exc) from exc


@router.get(
    "/stats",
    response_model=CrowdShieldStatsResponse,
    summary="Public k-anonymous CrowdShield aggregate statistics",
)
def get_stats(
    request: Request,
    service: CrowdShieldService = Depends(get_crowdshield_service),
    limiter: SlidingWindowRateLimiter = Depends(get_read_limiter),
) -> CrowdShieldStatsResponse:
    client_ip = request.client.host if request.client else "unknown"
    _enforce_rate_limit(limiter, f"ip:{client_ip}")
    try:
        return service.get_public_stats()
    except Exception as exc:
        raise _map_crowdshield_error(exc) from exc


@router.get(
    "/clusters",
    response_model=CrowdShieldClusterListResponse,
    summary="Public anonymized scam patterns (>= 2 distinct users only)",
)
def list_clusters(
    request: Request,
    limit: int = Query(default=20, ge=1, le=50),
    offset: int = Query(default=0, ge=0),
    service: CrowdShieldService = Depends(get_crowdshield_service),
    limiter: SlidingWindowRateLimiter = Depends(get_read_limiter),
) -> CrowdShieldClusterListResponse:
    client_ip = request.client.host if request.client else "unknown"
    _enforce_rate_limit(limiter, f"ip:{client_ip}")
    try:
        return service.list_public_clusters(limit=limit, offset=offset)
    except Exception as exc:
        raise _map_crowdshield_error(exc) from exc


@router.delete(
    "/my-contributions",
    response_model=CrowdShieldDeleteContributionsResponse,
    summary="Delete all of the authenticated user's own CrowdShield reports and feedback",
)
def delete_my_contributions(
    request: Request,
    user: AuthenticatedUser = Depends(require_authenticated_user),
    service: CrowdShieldService = Depends(get_crowdshield_service),
    limiter: SlidingWindowRateLimiter = Depends(get_write_limiter),
) -> CrowdShieldDeleteContributionsResponse:
    client_ip = request.client.host if request.client else "unknown"
    _enforce_rate_limit(limiter, f"user:{user.user_id}")
    _enforce_rate_limit(limiter, f"ip:{client_ip}")
    try:
        return service.delete_my_contributions(user_id=user.user_id)
    except Exception as exc:
        raise _map_crowdshield_error(exc) from exc
