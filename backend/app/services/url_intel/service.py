from app.core.config import Settings
from app.schemas.scan import RiskLevel
from app.schemas.url import (
    ThreatIntelProviderResult,
    UrlAnalysisMode,
    UrlCheckRequest,
    UrlCheckResponse,
)
from app.services.url_intel.heuristics import analyze_url_heuristics
from app.services.url_intel.providers.safe_browsing import check_google_safe_browsing
from app.services.url_intel.providers.virustotal import check_virustotal
from app.services.url_intel.validator import ParsedUrlInfo, validate_and_parse_url


def analyze_url(
    request: UrlCheckRequest,
    settings: Settings,
) -> tuple[UrlCheckResponse, ParsedUrlInfo]:
    """
    Validate, analyze offline with heuristics, and optionally check external threat intel.

    Returns (response, parsed_info) so the route layer can log ONLY the redacted URL.
    """
    info = validate_and_parse_url(request.url)
    components, indicators, score, risk_level, risk_label = analyze_url_heuristics(info)

    gsb = check_google_safe_browsing(
        info.normalized_url,
        enabled=settings.url_intel_enabled,
        api_key=settings.google_safe_browsing_api_key,
        external_consent=request.external_lookup_consent,
        is_private_target=info.is_private_or_reserved,
    )
    vt = check_virustotal(
        info.normalized_url,
        enabled=settings.url_intel_enabled,
        api_key=settings.virustotal_api_key,
        external_consent=request.external_lookup_consent,
        is_private_target=info.is_private_or_reserved,
    )
    threat_intel: list[ThreatIntelProviderResult] = [gsb, vt]

    any_external_ran = any(item.status in {"clean", "flagged", "error"} for item in threat_intel)
    analysis_mode: UrlAnalysisMode = "hybrid" if any_external_ran else "heuristic_only"

    any_flagged = any(item.status == "flagged" for item in threat_intel)
    if any_flagged:
        # Escalate clearly when external threat intel flags the URL — still distinct from heuristics.
        score = max(score, 85)
        risk_level = "HIGH"
        risk_label = "High Risk"

    # Build consistent summary (NEVER claims a URL is "safe").
    final_level: RiskLevel = risk_level
    indicator_count = len(indicators)
    if any_flagged:
        summary = (
            "External threat intelligence flagged this URL as potentially malicious. "
            "Do not open it or enter any personal or banking information."
        )
    elif final_level == "HIGH":
        summary = (
            f"High Risk — {indicator_count} suspicious structural indicator"
            f"{'s' if indicator_count != 1 else ''} detected offline. Do not open this link "
            "without independent verification through official channels."
        )
    elif final_level == "MEDIUM":
        summary = (
            f"Suspicious — {indicator_count} structural indicator"
            f"{'s' if indicator_count != 1 else ''} warrant caution. Verify the destination domain "
            "directly via an official website or app before clicking."
        )
    elif score == 0:
        summary = (
            "No known structural scam indicators were detected offline. "
            "This does NOT guarantee that the URL is safe."
        )
    else:
        summary = (
            f"Few Indicators Detected ({indicator_count} offline indicator"
            f"{'s' if indicator_count != 1 else ''}). This does NOT guarantee that the URL is safe."
        )

    # Tailored, safe next-step recommendations.
    recommended_actions: list[str] = []
    indicator_ids = {ind.id for ind in indicators}
    if any_flagged or final_level == "HIGH":
        recommended_actions.append("Do NOT click, open, or forward this link.")
    if "private_or_reserved_target" in indicator_ids:
        recommended_actions.append(
            "Avoid opening unfamiliar links pointing to local or internal network addresses."
        )
    if "url_shortener" in indicator_ids:
        recommended_actions.append(
            "Do not follow shortened links blindly. Ask the sender for the full official domain name."
        )
    if "apk_download_path" in indicator_ids:
        recommended_actions.append(
            "Never install APK files downloaded from messages. Use only official app stores."
        )
    if "unencrypted_http" in indicator_ids:
        recommended_actions.append(
            "Never enter passwords, OTPs, or payment details on unencrypted HTTP pages."
        )
    if "brand_impersonation_pattern" in indicator_ids or "punycode_host" in indicator_ids:
        recommended_actions.append(
            "Manually type the official bank or company address into your browser instead of trusting this link."
        )

    recommended_actions.append(
        "Check the owning domain carefully (the part immediately before the first '/' and ending TLD)."
    )
    if final_level in {"HIGH", "MEDIUM"} or any_flagged:
        recommended_actions.append(
            "If you already clicked and shared sensitive details, contact your bank and report at https://cybercrime.gov.in/ or call 1930 (India)."
        )
    else:
        recommended_actions.append(
            "If anything still feels suspicious, report cyber fraud in India at https://cybercrime.gov.in/ or call 1930."
        )

    # Transparent limitations (always distinguish heuristics from external APIs).
    limitations = [
        "PhishGuard NEVER opens, fetches, follows redirects on, or resolves DNS for user-submitted URLs.",
        "Heuristic structural scores (0–100) are indicator-based estimates, NOT calibrated probabilities.",
        "HTTPS encryption only protects data in transit — phishing websites frequently use valid HTTPS certificates.",
    ]
    if not any_external_ran:
        if info.is_private_or_reserved:
            limitations.append(
                "External threat-intelligence lookups were skipped because this is a private, loopback, or internal target."
            )
        elif not settings.url_intel_enabled:
            limitations.append(
                "External threat-intelligence providers (Google Safe Browsing, VirusTotal) are disabled by default."
            )
        elif not request.external_lookup_consent:
            limitations.append(
                "External threat-intelligence lookups were not performed because separate third-party sharing consent was not granted."
            )

    response = UrlCheckResponse(
        submitted_url=info.normalized_url,
        defanged_url=info.defanged_url,
        analysis_mode=analysis_mode,
        risk_score=score,
        risk_level=final_level,
        risk_label=risk_label,
        summary=summary,
        components=components,
        indicators=indicators,
        threat_intelligence=threat_intel,
        recommended_actions=recommended_actions,
        limitations=limitations,
    )
    return response, info
