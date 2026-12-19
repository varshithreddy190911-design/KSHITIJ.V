import logging

import httpx

from app.schemas.url import ThreatIntelProviderResult

logger = logging.getLogger("phishguard.url_intel.safebrowsing")

SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def check_google_safe_browsing(
    url: str,
    *,
    enabled: bool,
    api_key: str | None,
    external_consent: bool,
    is_private_target: bool,
    timeout_seconds: float = 5.0,
) -> ThreatIntelProviderResult:
    """
    Query Google Safe Browsing v4 API (Lookup API) strictly server-side.

    Enforces four hard gates before making any outbound call:
      1. URL_INTEL_ENABLED=true
      2. GOOGLE_SAFE_BROWSING_API_KEY configured
      3. Target is NOT private/loopback/reserved/internal
      4. User explicitly granted external_lookup_consent=true
    """
    if not enabled:
        return ThreatIntelProviderResult(
            provider="google_safe_browsing",
            display_name="Google Safe Browsing",
            status="disabled",
            summary="Disabled by default (URL_INTEL_ENABLED is false).",
        )

    if not api_key or not api_key.strip():
        return ThreatIntelProviderResult(
            provider="google_safe_browsing",
            display_name="Google Safe Browsing",
            status="unconfigured",
            summary="Not configured — add GOOGLE_SAFE_BROWSING_API_KEY to backend/.env.",
        )

    if is_private_target:
        return ThreatIntelProviderResult(
            provider="google_safe_browsing",
            display_name="Google Safe Browsing",
            status="skipped_private_target",
            summary="Skipped — private, loopback, or internal addresses are never sent to external providers.",
        )

    if not external_consent:
        return ThreatIntelProviderResult(
            provider="google_safe_browsing",
            display_name="Google Safe Browsing",
            status="consent_required",
            summary="Not queried — explicit third-party lookup consent was not granted.",
        )

    payload = {
        "client": {"clientId": "phishguard", "clientVersion": "0.4.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        with httpx.Client(timeout=timeout_seconds, follow_redirects=False) as client:
            response = client.post(
                SAFE_BROWSING_ENDPOINT,
                params={"key": api_key.strip()},
                json=payload,
            )
        if response.status_code != 200:
            logger.warning("Safe Browsing lookup returned HTTP %s", response.status_code)
            return ThreatIntelProviderResult(
                provider="google_safe_browsing",
                display_name="Google Safe Browsing",
                status="error",
                summary=f"Lookup unavailable (HTTP {response.status_code}).",
            )

        data = response.json()
        matches = data.get("matches", []) if isinstance(data, dict) else []
        if matches:
            threat_types = sorted(
                {str(m.get("threatType", "UNKNOWN_THREAT")) for m in matches if isinstance(m, dict)}
            )
            return ThreatIntelProviderResult(
                provider="google_safe_browsing",
                display_name="Google Safe Browsing",
                status="flagged",
                summary=f"Flagged by Google Safe Browsing ({len(threat_types)} threat type(s)).",
                details=threat_types,
            )

        return ThreatIntelProviderResult(
            provider="google_safe_browsing",
            display_name="Google Safe Browsing",
            status="clean",
            summary="No matches listed in Google Safe Browsing at this time. This does NOT guarantee the URL is safe.",
        )
    except httpx.TimeoutException:
        logger.warning("Safe Browsing lookup timed out")
        return ThreatIntelProviderResult(
            provider="google_safe_browsing",
            display_name="Google Safe Browsing",
            status="error",
            summary="Lookup timed out. Try again later.",
        )
    except httpx.HTTPError:
        logger.warning("Safe Browsing lookup network error")
        return ThreatIntelProviderResult(
            provider="google_safe_browsing",
            display_name="Google Safe Browsing",
            status="error",
            summary="Lookup unavailable due to a network error.",
        )
