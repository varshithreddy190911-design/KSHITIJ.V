import logging

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status

from app.core.config import Settings, get_settings
from app.core.rate_limit import SlidingWindowRateLimiter
from app.schemas.screenshot import ScreenshotScanResponse
from app.services.analysis import ProviderNotConfiguredError
from app.services.screenshot.ocr.base import (
    OcrBusyError,
    OcrProcessingError,
    OcrProvider,
    OcrTimeoutError,
    OcrUnavailableError,
)
from app.services.screenshot.service import scan_screenshot
from app.services.screenshot.validator import (
    InvalidScreenshotError,
    ScreenshotTooLargeError,
)

logger = logging.getLogger("phishguard.screenshot")

router = APIRouter(tags=["Screenshot Scanner"])


def get_screenshot_rate_limiter(request: Request) -> SlidingWindowRateLimiter:
    """Return the app-scoped screenshot scanner rate limiter."""
    return request.app.state.screenshot_rate_limiter


def get_ocr_provider(request: Request) -> OcrProvider:
    """Return the app-scoped local OCR provider."""
    return request.app.state.ocr_provider


@router.post(
    "/screenshot-scan",
    response_model=ScreenshotScanResponse,
    summary="Extract text from a suspicious screenshot locally and analyze it",
    responses={
        400: {"description": "Invalid, spoofed, corrupted, or unsupported image."},
        413: {"description": "Uploaded screenshot exceeds the maximum size limit."},
        422: {"description": "Missing consent or malformed multipart request."},
        429: {"description": "Rate limit exceeded."},
        500: {"description": "Unexpected OCR processing failure."},
        503: {"description": "Local OCR engine unavailable or busy."},
        504: {"description": "OCR processing timed out."},
    },
)
async def screenshot_scan(
    request: Request,
    file: UploadFile = File(..., description="PNG, JPG, JPEG, or WebP screenshot (max 5 MB default)."),
    consent: bool = Form(
        ...,
        description="Required explicit consent to upload and process the screenshot locally on the backend.",
    ),
    external_ai_consent: bool = Form(
        default=False,
        description=(
            "Separate optional consent required before sending OCR-extracted text "
            "(never the image) to a third-party AI provider."
        ),
    ),
    language: str = Form(default="en", max_length=16),
    settings: Settings = Depends(get_settings),
    rate_limiter: SlidingWindowRateLimiter = Depends(get_screenshot_rate_limiter),
    ocr_provider: OcrProvider = Depends(get_ocr_provider),
) -> ScreenshotScanResponse:
    """
    Stateless local OCR + scam analysis endpoint.

    Privacy & security guarantees:
    - Image is validated strictly in memory (magic bytes, MIME match, dimensions, pixel bomb cap).
    - Original screenshot is never persisted or sent to third-party OCR/AI services.
    - Extracted private text is never logged.
    - Separate `external_ai_consent` is required before any external AI analysis could run.
    """
    if consent is not True:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "error": "consent_required",
                "message": "Explicit consent is required before uploading and analyzing a screenshot.",
            },
        )

    client_ip = request.client.host if request.client else "unknown"
    allowed, retry_after = rate_limiter.allow(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": "rate_limit_exceeded",
                "message": "Too many screenshot scan requests. Please wait before trying again.",
            },
            headers={"Retry-After": str(retry_after)},
        )

    # Read bounded bytes from the upload stream (defends against spoofed Content-Length).
    max_bytes = settings.max_screenshot_upload_bytes
    try:
        raw_bytes = await file.read(max_bytes + 1)
    finally:
        await file.close()

    if len(raw_bytes) > max_bytes:
        limit_mb = max_bytes / (1024 * 1024)
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail={
                "error": "payload_too_large",
                "message": f"Uploaded image exceeds the maximum allowed size of {limit_mb:.1f} MB.",
            },
        )

    try:
        result = scan_screenshot(
            raw_bytes,
            filename=file.filename,
            declared_content_type=file.content_type,
            language=language,
            consent=True,
            external_ai_consent=external_ai_consent,
            settings=settings,
            ocr_provider=ocr_provider,
        )
    except ScreenshotTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail={"error": "payload_too_large", "message": str(exc)},
        ) from exc
    except InvalidScreenshotError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "invalid_screenshot", "message": str(exc)},
        ) from exc
    except OcrBusyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "ocr_busy", "message": str(exc)},
            headers={"Retry-After": "3"},
        ) from exc
    except OcrUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "ocr_unavailable", "message": str(exc)},
        ) from exc
    except OcrTimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail={"error": "ocr_timeout", "message": str(exc)},
        ) from exc
    except OcrProcessingError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": "ocr_processing_error", "message": str(exc)},
        ) from exc
    except ProviderNotConfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "provider_not_configured", "message": str(exc)},
        ) from exc

    # Log ONLY non-sensitive metadata — NEVER log extracted private text or filenames!
    logger.info(
        "Screenshot scan completed format=%s size=%d ocr_ok=%s lang_used=%s risk_level=%s",
        result.screenshot.format,
        result.screenshot.size_bytes,
        result.ocr.ocr_succeeded,
        result.ocr.language_used,
        result.analysis.risk_level if result.analysis else "NONE",
    )
    return result
