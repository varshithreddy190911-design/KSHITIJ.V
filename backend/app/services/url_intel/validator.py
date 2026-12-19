import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

ALLOWED_SCHEMES = frozenset({"http", "https"})

# Sensitive query parameter names redacted from logs (case-insensitive).
SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "id_token",
        "refresh_token",
        "auth",
        "authorization",
        "key",
        "api_key",
        "apikey",
        "secret",
        "password",
        "passwd",
        "pwd",
        "pass",
        "otp",
        "pin",
        "code",
        "session",
        "sessionid",
        "sid",
        "sig",
        "signature",
        "jwt",
        "email",
    }
)

# Hosts that represent local, internal, or cloud-metadata targets.
INTERNAL_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.azure.com",
    }
)

INTERNAL_SUFFIXES = (".local", ".localhost", ".internal", ".home.arpa", ".corp", ".lan")

_DECIMAL_INT_IP_RE = re.compile(r"^\d{1,10}$")
_HEX_INT_IP_RE = re.compile(r"^0x[0-9a-f]{1,8}$", re.IGNORECASE)
_OCTAL_OR_MIXED_IPV4_RE = re.compile(r"^(?:0[0-7]*|0x[0-9a-f]+|\d+)(?:\.(?:0[0-7]*|0x[0-9a-f]+|\d+)){1,3}$", re.IGNORECASE)
_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")


class UnsafeUrlError(ValueError):
    """Raised when a submitted URL uses an unsafe scheme or malformed syntax."""


@dataclass(frozen=True)
class ParsedUrlInfo:
    """Validated, parsed URL data produced purely from string inspection (zero DNS/HTTP)."""

    normalized_url: str
    defanged_url: str
    redacted_for_log: str
    scheme: str
    hostname: str
    port: int | None
    path: str
    query: str
    query_param_count: int
    has_fragment: bool
    has_userinfo: bool
    is_https: bool
    ip_address: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    is_ip_literal: bool
    is_obfuscated_ip: bool
    is_private_or_reserved: bool
    is_punycode: bool
    has_non_ascii_host: bool
    subdomain_depth: int


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Detect decimal, hex, or shorthand octal/dotted IPv4 forms without DNS resolution."""
    candidate = host.strip("[]")
    if _DECIMAL_INT_IP_RE.match(candidate):
        num = int(candidate, 10)
        if 0 <= num <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(num)
    if _HEX_INT_IP_RE.match(candidate):
        num = int(candidate, 16)
        if 0 <= num <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(num)
    if _OCTAL_OR_MIXED_IPV4_RE.match(candidate):
        parts = candidate.split(".")
        try:
            parsed_parts: list[int] = []
            for p in parts:
                if p.lower().startswith("0x"):
                    parsed_parts.append(int(p, 16))
                elif p.startswith("0") and len(p) > 1:
                    parsed_parts.append(int(p, 8))
                else:
                    parsed_parts.append(int(p, 10))
            if any(v < 0 for v in parsed_parts):
                return None
            if len(parsed_parts) == 4 and all(v <= 255 for v in parsed_parts):
                return ipaddress.IPv4Address(parsed_parts)
            # Classful shorthand forms (a.b, a.b.c)
            if len(parsed_parts) == 2 and parsed_parts[0] <= 255 and parsed_parts[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((parsed_parts[0] << 24) | parsed_parts[1])
            if (
                len(parsed_parts) == 3
                and parsed_parts[0] <= 255
                and parsed_parts[1] <= 255
                and parsed_parts[2] <= 0xFFFF
            ):
                return ipaddress.IPv4Address(
                    (parsed_parts[0] << 24) | (parsed_parts[1] << 16) | parsed_parts[2]
                )
        except ValueError:
            return None
    return None


def _classify_ip(host: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address | None, bool]:
    """Return (parsed_ip_or_None, is_obfuscated_form)."""
    bare = host.strip("[]")
    try:
        return ipaddress.ip_address(bare), False
    except ValueError:
        pass
    obf = _parse_obfuscated_ipv4(bare)
    if obf is not None:
        return obf, True
    return None, False


def _is_private_or_reserved_host(
    hostname: str,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
) -> bool:
    lower = hostname.lower().rstrip(".")
    if lower in INTERNAL_HOSTNAMES or any(lower.endswith(sfx) for sfx in INTERNAL_SUFFIXES):
        return True
    if ip_obj is None:
        return False
    # Check IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1) as IPv4 as well.
    target: ipaddress.IPv4Address | ipaddress.IPv6Address = ip_obj
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        target = ip_obj.ipv4_mapped
    return bool(
        target.is_private
        or target.is_loopback
        or target.is_link_local
        or target.is_multicast
        or target.is_reserved
        or target.is_unspecified
    )


def _count_subdomain_depth(hostname: str, is_ip_literal: bool) -> int:
    if is_ip_literal:
        return 0
    labels = [lbl for lbl in hostname.rstrip(".").split(".") if lbl]
    # Standard registrable domain has ~2 labels (e.g. example.com); 3 for co.in-style.
    if len(labels) <= 2:
        return 0
    if len(labels) >= 3 and labels[-2] in {"co", "gov", "org", "ac", "net", "edu", "nic"} and len(labels[-1]) == 2:
        return max(0, len(labels) - 3)
    return max(0, len(labels) - 2)


def defang_url(url: str) -> str:
    """Produce a safe, non-clickable defanged representation for display."""
    defanged = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
    parts = urlsplit(defanged)
    if parts.hostname:
        safe_netloc = parts.netloc.replace(".", "[.]")
        return urlunsplit((parts.scheme, safe_netloc, parts.path, parts.query, parts.fragment))
    return defanged.replace(".", "[.]")


def redact_url_for_logging(raw_url: str) -> str:
    """
    Redact embedded userinfo credentials and sensitive query parameter values
    so logs never leak tokens, passwords, OTPs, emails, or session IDs.
    """
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return "[unparseable-url]"

    netloc = parts.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"[REDACTED]@{host_part}"

    redacted_query = ""
    if parts.query:
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        safe_pairs = [
            (k, "[REDACTED]" if k.lower() in SENSITIVE_QUERY_KEYS else v)
            for k, v in pairs
        ]
        redacted_query = urlencode(safe_pairs)

    return urlunsplit((parts.scheme, netloc, parts.path, redacted_query, ""))


def validate_and_parse_url(raw_url: str) -> ParsedUrlInfo:
    """
    Validate and parse a submitted URL without performing DNS or network access.

    Rejects unsafe schemes (javascript:, data:, file:, ftp:, etc.), backslash
    authority tricks, embedded whitespace, empty hosts, and invalid ports.
    """
    candidate = raw_url.strip()
    if not candidate:
        raise UnsafeUrlError("URL cannot be empty.")

    if any(ch.isspace() for ch in candidate):
        raise UnsafeUrlError("URL must not contain spaces or whitespace characters.")

    # Catch backslash authority confusion (e.g., https://bank.com\@evil.example).
    if "\\" in candidate:
        raise UnsafeUrlError(
            "URL contains a backslash ('\\'), which is invalid and commonly used for host spoofing."
        )

    scheme_match = _SCHEME_PREFIX_RE.match(candidate)
    if not scheme_match:
        raise UnsafeUrlError(
            "URL must start with http:// or https:// so the scheme is unambiguous."
        )

    scheme = scheme_match.group(1).lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeUrlError(
            f"Unsupported or unsafe URL scheme '{scheme}:'. Only http:// and https:// URLs are allowed."
        )

    # Require explicit double-slash authority delimiter (reject 'http:evil.com').
    after_scheme = candidate[len(scheme) + 1 :]
    if not after_scheme.startswith("//"):
        raise UnsafeUrlError("URL must use the standard 'http://' or 'https://' format.")

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise UnsafeUrlError("Malformed URL syntax.") from exc

    hostname = (parts.hostname or "").strip().lower()
    if not hostname:
        raise UnsafeUrlError("URL is missing a valid hostname.")

    # Validate port explicitly (raises ValueError on non-numeric or out-of-range).
    try:
        port = parts.port
    except ValueError as exc:
        raise UnsafeUrlError("URL contains an invalid port number.") from exc

    if port is not None and not (1 <= port <= 65535):
        raise UnsafeUrlError("URL port number must be between 1 and 65535.")

    has_userinfo = "@" in parts.netloc
    ip_obj, is_obfuscated_ip = _classify_ip(hostname)
    is_ip_literal = ip_obj is not None
    is_private_or_reserved = _is_private_or_reserved_host(hostname, ip_obj)
    is_punycode = "xn--" in hostname
    has_non_ascii_host = any(ord(ch) > 127 for ch in hostname)
    subdomain_depth = _count_subdomain_depth(hostname, is_ip_literal)
    query_param_count = len(parse_qsl(parts.query, keep_blank_values=True)) if parts.query else 0

    normalized_url = urlunsplit((scheme, parts.netloc, parts.path or "/", parts.query, parts.fragment))

    return ParsedUrlInfo(
        normalized_url=normalized_url,
        defanged_url=defang_url(normalized_url),
        redacted_for_log=redact_url_for_logging(normalized_url),
        scheme=scheme,
        hostname=hostname,
        port=port,
        path=parts.path or "/",
        query=parts.query,
        query_param_count=query_param_count,
        has_fragment=bool(parts.fragment),
        has_userinfo=has_userinfo,
        is_https=(scheme == "https"),
        ip_address=ip_obj,
        is_ip_literal=is_ip_literal,
        is_obfuscated_ip=is_obfuscated_ip,
        is_private_or_reserved=is_private_or_reserved,
        is_punycode=is_punycode,
        has_non_ascii_host=has_non_ascii_host,
        subdomain_depth=subdomain_depth,
    )
