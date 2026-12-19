import re
from urllib.parse import parse_qsl

from app.schemas.scan import RiskLevel, SeverityLevel
from app.schemas.url import UrlComponents, UrlIndicator
from app.services.url_intel.validator import ParsedUrlInfo

KNOWN_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "rb.gy",
        "is.gd",
        "shorturl.at",
        "cutt.ly",
        "ow.ly",
        "tiny.cc",
        "goo.gl",
        "v.gd",
        "t.ly",
        "lnkd.in",
        "buff.ly",
        "rebrand.ly",
        "bl.ink",
        "s.id",
        "short.io",
        "tr.im",
    }
)

HIGH_RISK_TLDS = frozenset(
    {
        "xyz",
        "top",
        "click",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "zip",
        "mov",
        "support",
        "verify",
        "icu",
        "buzz",
        "work",
        "rest",
    }
)

# Brand / finance / government keywords commonly abused in lookalike subdomains.
BRAND_KEYWORDS = (
    "sbi",
    "hdfc",
    "icici",
    "axisbank",
    "kotak",
    "pnb",
    "paytm",
    "phonepe",
    "gpay",
    "upi",
    "kyc",
    "aadhaar",
    "incometax",
    "paypal",
    "amazon",
    "google",
    "microsoft",
    "apple",
    "netflix",
    "whatsapp",
    "facebook",
    "instagram",
    "bank",
)

# Exact official registrable domains where those brand tokens are expected.
OFFICIAL_ALLOWLIST = frozenset(
    {
        "onlinesbi.sbi",
        "sbi.co.in",
        "hdfcbank.com",
        "icicibank.com",
        "axisbank.com",
        "kotak.com",
        "pnbindia.in",
        "paytm.com",
        "phonepe.com",
        "pay.google.com",
        "google.com",
        "paypal.com",
        "amazon.in",
        "amazon.com",
        "microsoft.com",
        "apple.com",
        "netflix.com",
        "whatsapp.com",
        "facebook.com",
        "instagram.com",
        "incometax.gov.in",
        "uidai.gov.in",
        "cybercrime.gov.in",
        "sancharsaathi.gov.in",
    }
)

SUSPICIOUS_PATH_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "kyc",
    "otp",
    "update-password",
    "reset-password",
    "password",
    "refund",
    "wallet",
    "unlock",
    "suspended",
    "confirm",
    "account-check",
)

OPEN_REDIRECT_PARAMS = frozenset(
    {"redirect", "redirect_uri", "redirect_url", "next", "url", "return", "return_to", "goto", "dest", "destination"}
)

_PERCENT_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")
_STANDARD_PORTS = frozenset({80, 443})


def _registrable_suffix(hostname: str) -> str:
    labels = [lbl for lbl in hostname.rstrip(".").split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)
    if len(labels) >= 3 and labels[-2] in {"co", "gov", "org", "ac", "net", "edu", "nic"} and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_shortener(hostname: str) -> bool:
    clean = hostname.rstrip(".")
    return clean in KNOWN_SHORTENERS or any(clean.endswith(f".{s}") for s in KNOWN_SHORTENERS)


def _has_mixed_scripts(hostname: str) -> bool:
    """Detect Latin mixed with Cyrillic or Greek characters (classic homoglyph spoofing)."""
    has_latin = False
    has_confusable = False
    for ch in hostname:
        code = ord(ch)
        if (0x0041 <= code <= 0x005A) or (0x0061 <= code <= 0x007A):
            has_latin = True
        elif (0x0400 <= code <= 0x04FF) or (0x0370 <= code <= 0x03FF):
            has_confusable = True
    return has_latin and has_confusable


def _classify_url_score(score: int) -> tuple[RiskLevel, str]:
    if score >= 60:
        return "HIGH", "High Risk"
    if score >= 30:
        return "MEDIUM", "Suspicious"
    return "LOW", "Few Indicators Detected"


def analyze_url_heuristics(
    info: ParsedUrlInfo,
) -> tuple[UrlComponents, list[UrlIndicator], int, RiskLevel, str]:
    """
    Perform purely offline structural & security heuristic checks on a parsed URL.

    Guarantees ZERO DNS lookups, HTTP requests, or redirect following.
    """
    indicators: list[UrlIndicator] = []
    score = 0

    def add_indicator(
        indicator_id: str,
        title: str,
        severity: SeverityLevel,
        category: str,
        weight: int,
        evidence: str,
        explanation: str,
    ) -> None:
        nonlocal score
        score += weight
        indicators.append(
            UrlIndicator(
                id=indicator_id,
                title=title,
                severity=severity,
                category=category,
                evidence=evidence,
                explanation=explanation,
            )
        )

    shortener = _is_shortener(info.hostname)

    # 1. Private / loopback / reserved / cloud-metadata host (SSRF target)
    if info.is_private_or_reserved:
        add_indicator(
            "private_or_reserved_target",
            "Private, loopback, or internal host detected",
            "HIGH",
            "ssrf_risk",
            45,
            info.hostname,
            (
                "This URL points to a local, private, link-local, or reserved internal address. "
                "PhishGuard never fetches user-submitted URLs and blocks internal targets from "
                "external threat-intelligence lookups."
            ),
        )

    # 2. HTTP vs HTTPS
    if not info.is_https:
        add_indicator(
            "unencrypted_http",
            "Unencrypted HTTP connection",
            "MEDIUM",
            "transport_security",
            18,
            f"{info.scheme}://",
            (
                "HTTP sends data without encryption, making traffic vulnerable to interception "
                "or tampering. Note that HTTPS alone also does NOT guarantee a site is legitimate."
            ),
        )

    # 3. IP-based literal host (including obfuscated decimal/hex/octal)
    if info.is_ip_literal:
        if info.is_obfuscated_ip:
            add_indicator(
                "obfuscated_ip_host",
                "Obfuscated IP address format in hostname",
                "HIGH",
                "obfuscation",
                35,
                info.hostname,
                (
                    "Uses a decimal, hexadecimal, or shorthand IP format to disguise the true "
                    "server address and evade simple blocklists."
                ),
            )
        else:
            add_indicator(
                "ip_literal_host",
                "Direct IP address instead of domain name",
                "HIGH",
                "suspicious_host",
                26,
                info.hostname,
                (
                    "Legitimate banks, employers, and government services almost never direct "
                    "users to raw IP addresses instead of official domain names."
                ),
            )

    # 4. Embedded userinfo spoofing (https://trusted.com@evil.example)
    if info.has_userinfo:
        add_indicator(
            "embedded_userinfo",
            "Embedded '@' credentials or host-spoofing prefix",
            "HIGH",
            "spoofing",
            36,
            "userinfo@hostname",
            (
                "Text before '@' in a URL is treated as username info and ignored as the "
                "destination host — a classic trick to disguise the real domain."
            ),
        )

    # 5. Punycode / IDN and mixed-script homoglyphs
    if info.is_punycode:
        add_indicator(
            "punycode_host",
            "Punycode (internationalized) domain detected",
            "HIGH",
            "homoglyph_risk",
            28,
            info.hostname,
            (
                "Domains starting with 'xn--' encode non-ASCII characters that can be used "
                "to visually imitate well-known brands (homograph attacks)."
            ),
        )
    if info.has_non_ascii_host:
        mixed = _has_mixed_scripts(info.hostname)
        add_indicator(
            "non_ascii_host",
            "Mixed-script lookalike characters in hostname" if mixed else "Non-ASCII characters in hostname",
            "HIGH" if mixed else "MEDIUM",
            "homoglyph_risk",
            32 if mixed else 18,
            info.hostname,
            (
                "Non-Latin characters (such as Cyrillic or Greek letters) inside a hostname "
                "can impersonate legitimate English brand names visually."
            ),
        )

    # 6. URL shortener detection (never followed)
    if shortener:
        add_indicator(
            "url_shortener",
            "Shortened URL hides true destination",
            "MEDIUM",
            "obfuscation",
            24,
            info.hostname,
            (
                "URL shorteners mask the final destination domain and redirect visitors. "
                "PhishGuard does NOT follow shortened links automatically to protect against "
                "SSRF, tracking, and redirect chains."
            ),
        )

    # 7. Subdomain depth & misleading brand impersonation
    registrable = _registrable_suffix(info.hostname)
    if info.subdomain_depth >= 3:
        add_indicator(
            "excessive_subdomains",
            "Deeply nested subdomains",
            "MEDIUM",
            "spoofing",
            18,
            f"{info.subdomain_depth} subdomain levels ({info.hostname})",
            (
                "Attackers frequently prepend trusted words inside deep subdomains while the "
                f"actual controlling domain is '{registrable}'."
            ),
        )

    if not info.is_ip_literal and registrable not in OFFICIAL_ALLOWLIST:
        host_compact = info.hostname.replace("-", "").replace(".", "")
        matched_brands = [
            kw for kw in BRAND_KEYWORDS
            if kw in info.hostname.split(".")[0:-1] or (len(kw) >= 4 and kw in host_compact)
        ]
        # Avoid flagging short ambiguous tokens like 'sbi' inside unrelated words.
        matched_brands = sorted(set(matched_brands))
        if matched_brands:
            # Extra weight if hyphenated or appears in a subdomain rather than registrable domain.
            in_subdomain = any(
                kw in info.hostname[: -len(registrable)] for kw in matched_brands
            ) if info.hostname != registrable else False
            has_hyphen = "-" in info.hostname
            add_indicator(
                "brand_impersonation_pattern",
                "Possible brand or banking keyword on unofficial domain",
                "HIGH" if (in_subdomain or has_hyphen) else "MEDIUM",
                "impersonation",
                26 if (in_subdomain or has_hyphen) else 18,
                f"{', '.join(matched_brands[:3])} on '{registrable}'",
                (
                    f"Keywords like '{matched_brands[0]}' appear on '{registrable}', which is not "
                    "on PhishGuard's small built-in list of official domains. Verify manually."
                ),
            )

    # 8. High-risk / frequently abused TLD
    if not info.is_ip_literal and "." in info.hostname:
        tld = info.hostname.rsplit(".", 1)[-1]
        if tld in HIGH_RISK_TLDS:
            add_indicator(
                "high_risk_tld",
                "Frequently abused top-level domain",
                "MEDIUM",
                "suspicious_tld",
                16,
                f".{tld}",
                (
                    f"The '.{tld}' extension is low-cost and heavily abused in short-lived "
                    "phishing and scam campaigns, though legitimate sites can also use it."
                ),
            )

    # 9. Non-standard port
    if info.port is not None and info.port not in _STANDARD_PORTS:
        add_indicator(
            "non_standard_port",
            "Non-standard network port",
            "MEDIUM",
            "unusual_structure",
            14,
            f":{info.port}",
            (
                "Most legitimate public web services use standard ports 80 (HTTP) or 443 (HTTPS). "
                "Unusual ports can indicate temporary or misconfigured phishing hosts."
            ),
        )

    # 10. Suspicious path keywords & APK downloads
    lower_path = info.path.lower()
    if lower_path.endswith(".apk"):
        add_indicator(
            "apk_download_path",
            "Direct Android APK download link",
            "HIGH",
            "malware_risk",
            32,
            info.path,
            (
                "Links pointing directly to .apk files bypass official app store security checks "
                "and are a common vector for banking malware in India."
            ),
        )
    else:
        path_hits = [kw for kw in SUSPICIOUS_PATH_KEYWORDS if kw in lower_path]
        if path_hits:
            add_indicator(
                "suspicious_path_keywords",
                "Sensitive action keywords in URL path",
                "LOW",
                "phishing_lure",
                10,
                ", ".join(path_hits[:3]),
                (
                    "Terms like login, verify, KYC, or OTP in the path warrant careful checking "
                    "of the exact owning domain before entering any information."
                ),
            )

    # 11. Open-redirect query parameters
    if info.query:
        query_keys = [k.lower() for k, _ in parse_qsl(info.query, keep_blank_values=True)]
        redirect_hits = sorted({k for k in query_keys if k in OPEN_REDIRECT_PARAMS})
        if redirect_hits:
            add_indicator(
                "open_redirect_parameter",
                "Potential redirect parameter in query string",
                "LOW",
                "redirect_risk",
                10,
                ", ".join(redirect_hits[:3]),
                (
                    "Query parameters such as 'redirect=' or 'next=' can sometimes forward "
                    "visitors to a different destination after opening the initial link."
                ),
            )

    # 12. Excessive URL length & heavy percent-encoding
    url_len = len(info.normalized_url)
    if url_len > 150:
        add_indicator(
            "excessive_url_length",
            "Unusually long URL",
            "LOW",
            "obfuscation",
            8,
            f"{url_len} characters",
            (
                "Very long URLs are sometimes used to hide the true domain or push suspicious "
                "parameters out of view on mobile screens."
            ),
        )

    encoded_matches = _PERCENT_ENCODING_RE.findall(info.normalized_url)
    if len(encoded_matches) >= 6:
        add_indicator(
            "heavy_percent_encoding",
            "Heavy percent-encoding in URL",
            "MEDIUM",
            "obfuscation",
            12,
            f"{len(encoded_matches)} encoded sequences",
            (
                "Excessive '%XX' encoding can obscure keywords, redirect targets, or filenames "
                "from casual inspection."
            ),
        )

    clamped_score = max(0, min(100, score))
    risk_level, risk_label = _classify_url_score(clamped_score)

    components = UrlComponents(
        scheme=info.scheme,
        hostname=info.hostname,
        port=info.port,
        path=info.path,
        query_param_count=info.query_param_count,
        has_fragment=info.has_fragment,
        has_userinfo=info.has_userinfo,
        is_https=info.is_https,
        is_ip_literal=info.is_ip_literal,
        is_private_or_reserved_ip=info.is_private_or_reserved,
        is_punycode=info.is_punycode,
        has_non_ascii_host=info.has_non_ascii_host,
        subdomain_depth=info.subdomain_depth,
        is_shortener=shortener,
        url_length=url_len,
    )

    return components, indicators, clamped_score, risk_level, risk_label
