import logging

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.v1.router import api_router
from app.core.config import Settings, get_settings

logger = logging.getLogger("phishguard")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach baseline defensive HTTP security headers to every response."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject oversized HTTP request bodies before reading them into memory."""

    def __init__(self, app, max_bytes: int, upload_paths: dict[str, int] | None = None):
        super().__init__(app)
        self.max_bytes = max_bytes
        self.upload_paths = upload_paths or {}

    async def dispatch(self, request: Request, call_next):
        limit = self.upload_paths.get(request.url.path, self.max_bytes)
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > limit:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={
                            "error": "payload_too_large",
                            "message": f"Request body exceeds the {limit} byte limit.",
                        },
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={
                        "error": "invalid_content_length",
                        "message": "Invalid Content-Length header.",
                    },
                )
        return await call_next(request)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    app_settings = settings or get_settings()

    app = FastAPI(
        title=app_settings.app_name,
        version=app_settings.app_version,
        description="Backend API for PhishGuard — Don't Trust. Verify.",
        docs_url="/docs" if app_settings.docs_enabled else None,
        redoc_url="/redoc" if app_settings.docs_enabled else None,
        openapi_url="/openapi.json" if app_settings.docs_enabled else None,
    )

    from app.core.auth import HttpSupabaseAuthVerifier
    from app.core.rate_limit import SlidingWindowRateLimiter
    from app.services.crowdshield.service import CrowdShieldService
    from app.services.crowdshield.supabase_repository import SupabaseCrowdShieldRepository
    from app.services.screenshot.ocr import TesseractOcrProvider

    app.state.scan_rate_limiter = SlidingWindowRateLimiter(
        max_requests=app_settings.scan_rate_limit_requests,
        window_seconds=app_settings.scan_rate_limit_window_seconds,
    )
    app.state.url_rate_limiter = SlidingWindowRateLimiter(
        max_requests=app_settings.url_check_rate_limit_requests,
        window_seconds=app_settings.url_check_rate_limit_window_seconds,
    )
    app.state.screenshot_rate_limiter = SlidingWindowRateLimiter(
        max_requests=app_settings.screenshot_rate_limit_requests,
        window_seconds=app_settings.screenshot_rate_limit_window_seconds,
    )
    app.state.crowdshield_read_rate_limiter = SlidingWindowRateLimiter(
        max_requests=app_settings.crowdshield_read_rate_limit_requests,
        window_seconds=app_settings.crowdshield_read_rate_limit_window_seconds,
    )
    app.state.crowdshield_write_rate_limiter = SlidingWindowRateLimiter(
        max_requests=app_settings.crowdshield_write_rate_limit_requests,
        window_seconds=app_settings.crowdshield_write_rate_limit_window_seconds,
    )
    app.state.ocr_provider = TesseractOcrProvider(
        tesseract_cmd=app_settings.tesseract_cmd,
        timeout_seconds=app_settings.ocr_timeout_seconds,
        max_concurrent_jobs=app_settings.ocr_max_concurrent_jobs,
    )
    app.state.auth_verifier = HttpSupabaseAuthVerifier(app_settings)
    app.state.crowdshield_service = CrowdShieldService(
        app_settings,
        SupabaseCrowdShieldRepository(app_settings),
    )
    app.dependency_overrides[get_settings] = lambda: app_settings

    # Order matters: outermost middleware runs first on requests, last on responses.
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        RequestSizeLimitMiddleware,
        max_bytes=app_settings.max_request_size_bytes,
        upload_paths={
            # Allow 256 KB multipart framing overhead above the strict image byte limit.
            "/api/v1/screenshot-scan": app_settings.max_screenshot_upload_bytes + 262_144,
        },
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=app_settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Accept", "Authorization"],
    )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        safe_details = []
        for err in exc.errors():
            safe_err = {
                "loc": err.get("loc", ()),
                "msg": err.get("msg", "Invalid value."),
                "type": err.get("type", "value_error"),
            }
            safe_details.append(safe_err)
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "error": "validation_error",
                "message": safe_details[0]["msg"] if safe_details else "The request data is invalid.",
                "details": safe_details,
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        # Log internally without exposing stack traces or secrets to callers.
        logger.exception("Unhandled error while processing %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "internal_server_error",
                "message": "An unexpected error occurred. Please try again later.",
            },
        )

    app.include_router(api_router)

    @app.get("/", tags=["Root"], summary="Service root")
    def read_root() -> dict[str, str]:
        return {
            "service": app_settings.app_name,
            "tagline": "Don't Trust. Verify.",
            "phase": app_settings.app_phase,
            "health": "/api/v1/health",
        }

    return app


app = create_app()
