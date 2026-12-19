import base64
import logging

import httpx

from app.schemas.url import ThreatIntelProviderResult

logger = logging.getLogger("phishguard.url_intel.virustotal")

VIRUSTOTAL_URL_LOOKUP_BASE = "https://www.virustotal.com/api/v3/urls"


def encode_virustotal_url_id(url: str) -> str:
    """VirusTotal v3 URL identifier: unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def check_virustotal(
    url: str,
    *,
    enabled: bool,
    api_key: str | None,
    external_consent: bool,
    is_private_target: bool,
    timeout_seconds: float = 6.0,
) -> ThreatIntelProviderResult:
    """
    Passive VirusTotal v3 URL reputation lookup (GET /api/v3/urls/{id}).

    Never submits a live crawl request and enforces all four hard gates:
      1. URL_INTEL_ENABLED=true
      2. VIRUSTOTAL_API_KEY configured
      3. Target is NOT private/loopback/reserved/internal
      4. User explicitly granted external_lookup_consent=true
    """
    if not enabled:
        return ThreatIntelProviderResult(
            provider="virustotal",
            display_name="VirusTotal",
            status="disabled",
            summary="Disabled by default (URL_INTEL_ENABLED is false).",
        )

    if not api_key or not api_key.strip():
        return ThreatIntelProviderResult(
            provider="virustotal",
            display_name="VirusTotal",
            status="unconfigured",
            summary="Not configured — add VIRUSTOTAL_API_KEY to backend/.env.",
        )

    if is_private_target:
        return ThreatIntelProviderResult(
            provider="virustotal",
            display_name="VirusTotal",
            status="skipped_private_target",
            summary="Skipped — private, loopback, or internal addresses are never sent to external providers.",
        )

    if not external_consent:
        return ThreatIntelProviderResult(
            provider="virustotal",
            display_name="VirusTotal",
            status="consent_required",
            summary="Not queried — explicit third-party lookup consent was not granted.",
        )

    url_id = encode_virustotal_url_id(url)
    endpoint = f"{VIRUSTOTAL_URL_LOOKUP_BASE}/{url_id}"

    try:
        with httpx.Client(timeout=timeout_seconds, follow_redirects=False) as client:
            response = client.get(
                endpoint,
                headers={"x-apikey": api_key.strip(), "Accept": "application/json"},
            )

        if response.status_code == 404:
            return ThreatIntelProviderResult(
                provider="virustotal",
                display_name="VirusTotal",
                status="clean",
                summary="URL has no existing VirusTotal report. Absence of a report does NOT mean it is safe.",
            )

        if response.status_code != 200:
            logger.warning("VirusTotal lookup returned HTTP %s", response.status_code)
            return ThreatIntelProviderResult(
                provider="virustotal",
                display_name="VirusTotal",
                status="error",
                summary=f"Lookup unavailable (HTTP {response.status_code}).",
            )

        data = response.json()
        stats = (
            data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            if isinstance(data, dict)
            else {}
        )
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)

        if malicious > 0 or suspicious > 0:
            details = [f"Malicious detections: {malicious}", f"Suspicious detections: {suspicious}"]
            return ThreatIntelProviderResult(
                provider="virustotal",
                display_name="VirusTotal",
                status="flagged",
                summary=f"Flagged by VirusTotal engines ({malicious} malicious, {suspicious} suspicious).",
                details=details,
            )

        return ThreatIntelProviderResult(
            provider="virustotal",
            display_name="VirusTotal",
            status="clean",
            summary=(
                f"No malicious or suspicious detections in cached report ({harmless} harmless). "
                "This does NOT guarantee the URL is safe."
            ),
        )
    except httpx.TimeoutException:
        logger.warning("VirusTotal lookup timed out")
        return ThreatIntelProviderResult(
            provider="virustotal",
            display_name="VirusTotal",
            status="error",
            summary="Lookup timed out. Try again later.",
        )
    except httpx.HTTPError:
        logger.warning("VirusTotal lookup network error")
        return ThreatIntelProviderResult(
            provider="virustotal",
            display_name="VirusTotal",
            status="error",
            summary="Lookup unavailable due to a network error.",
        )
