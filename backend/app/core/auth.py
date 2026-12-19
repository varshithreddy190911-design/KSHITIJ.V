import logging
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

import httpx
from fastapi import Depends, HTTPException, Request, status

from app.core.config import Settings, get_settings

logger = logging.getLogger("phishguard.auth")


@dataclass(frozen=True)
class AuthenticatedUser:
    """Verified Supabase user identity extracted strictly from a valid JWT."""

    user_id: UUID


class AuthError(Exception):
    """Base authentication error safe to map directly to HTTP responses."""


class AuthUnconfiguredError(AuthError):
    """Raised when backend Supabase JWT verification is not configured."""


class InvalidTokenError(AuthError):
    """Raised when the bearer token is missing, malformed, expired, or invalid."""


class AuthServiceUnavailableError(AuthError):
    """Raised when Supabase Auth cannot be reached safely."""


class SupabaseAuthVerifier(Protocol):
    """Pluggable verifier interface (allows offline fakes in pytest)."""

    def verify_bearer_token(self, token: str) -> AuthenticatedUser:
        """Verify a Supabase access JWT and return the authenticated user's UUID."""


class HttpSupabaseAuthVerifier:
    """
    Verifies Supabase access JWTs server-side via GET {SUPABASE_URL}/auth/v1/user.

    Security guarantees:
    - Uses SUPABASE_PUBLISHABLE_KEY (least-privilege), NEVER service_role.
    - Disables HTTP redirects and enforces a strict timeout.
    - Never logs raw bearer tokens, emails, or upstream bodies.
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def verify_bearer_token(self, token: str) -> AuthenticatedUser:
        cleaned = token.strip()
        if not cleaned or len(cleaned) > 8192 or any(ch.isspace() for ch in cleaned):
            raise InvalidTokenError("Invalid authorization token format.")

        if not self._settings.has_supabase_auth_config:
            raise AuthUnconfiguredError("Authentication verification is not configured on this server.")

        base_url = (self._settings.supabase_url or "").strip().rstrip("/")
        pub_key = (self._settings.supabase_publishable_key or "").strip()
        url = f"{base_url}/auth/v1/user"

        try:
            with httpx.Client(
                timeout=self._settings.crowdshield_timeout_seconds,
                follow_redirects=False,
            ) as client:
                resp = client.get(
                    url,
                    headers={
                        "apikey": pub_key,
                        "Authorization": f"Bearer {cleaned}",
                        "Accept": "application/json",
                    },
                )
        except httpx.TimeoutException as exc:
            logger.warning("Supabase Auth verification timed out.")
            raise AuthServiceUnavailableError("Authentication service timed out.") from exc
        except httpx.RequestError as exc:
            logger.warning("Supabase Auth verification network error: %s", type(exc).__name__)
            raise AuthServiceUnavailableError("Could not reach authentication service.") from exc

        if resp.status_code in (401, 403):
            raise InvalidTokenError("Invalid or expired session token.")
        if resp.status_code != 200:
            logger.warning("Supabase Auth returned unexpected status=%d", resp.status_code)
            raise AuthServiceUnavailableError("Authentication service returned an unexpected error.")

        try:
            payload = resp.json()
            raw_id = payload.get("id")
            if not isinstance(raw_id, str):
                raise InvalidTokenError("Authentication response missing valid user identity.")
            user_id = UUID(raw_id)
        except (ValueError, TypeError, AttributeError) as exc:
            raise InvalidTokenError("Authentication response contained an invalid user identity.") from exc

        return AuthenticatedUser(user_id=user_id)


def extract_bearer_token(request: Request) -> str | None:
    """Return the raw Bearer token from Authorization header, or None if absent."""
    header = request.headers.get("authorization")
    if header is None:
        return None
    parts = header.strip().split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise InvalidTokenError("Authorization header must use 'Bearer <token>' format.")
    return parts[1].strip()


def get_auth_verifier(request: Request) -> SupabaseAuthVerifier:
    """Return the app-scoped JWT verifier instance."""
    verifier = getattr(request.app.state, "auth_verifier", None)
    if verifier is None:
        verifier = HttpSupabaseAuthVerifier(get_settings())
    return verifier


def verify_request_user(
    request: Request,
    verifier: SupabaseAuthVerifier,
    *,
    required: bool,
) -> AuthenticatedUser | None:
    """Verify the caller's JWT when required or present; map failures to safe HTTP errors."""
    try:
        token = extract_bearer_token(request)
    except InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "invalid_authorization_header", "message": str(exc)},
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if token is None:
        if required:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error": "authentication_required",
                    "message": "Sign in with a valid PhishGuard session to perform this action.",
                },
                headers={"WWW-Authenticate": "Bearer"},
            )
        return None

    try:
        return verifier.verify_bearer_token(token)
    except InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "invalid_token", "message": str(exc)},
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except AuthUnconfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "auth_not_configured", "message": str(exc)},
        ) from exc
    except AuthServiceUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": "auth_unavailable", "message": str(exc)},
        ) from exc


def require_authenticated_user(
    request: Request,
    verifier: SupabaseAuthVerifier = Depends(get_auth_verifier),
) -> AuthenticatedUser:
    """FastAPI dependency requiring a valid Supabase Bearer JWT."""
    user = verify_request_user(request, verifier, required=True)
    assert user is not None
    return user
