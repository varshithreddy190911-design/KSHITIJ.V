import hashlib
import hmac
import re
import unicodedata

# Strip Unicode format/zero-width/bidi controls and non-whitespace control characters.
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")
_OUTER_TRIM_RE = re.compile(r"^[\s.,!?;:\"'`\-]+|[\s.,!?;:\"'`\-]+$")


def canonicalize_exact_text(text: str) -> str:
    """
    Produce a deterministic canonical form for exact-duplicate HMAC fingerprinting.

    Preserves wording, URLs, phones, amounts, and names so only genuinely identical
    messages (differing in case, Unicode form, invisible characters, or whitespace)
    share an exact fingerprint.
    """
    normalized = unicodedata.normalize("NFKC", text)
    normalized = _ZERO_WIDTH_RE.sub("", normalized)
    # Remove remaining non-whitespace control chars (Unicode category Cc).
    cleaned_chars = [
        ch if (ch.isspace() or unicodedata.category(ch) != "Cc") else " "
        for ch in normalized
    ]
    collapsed = _WHITESPACE_RE.sub(" ", "".join(cleaned_chars)).strip().lower()
    return _OUTER_TRIM_RE.sub("", collapsed)


def compute_exact_fingerprint(canonical_text: str, *, secret: str, key_version: int) -> str:
    """
    Compute domain-separated keyed HMAC-SHA256 hex digest (64 lowercase hex chars).

    Domain separation (`exact:v{key_version}:`) guarantees digests never collide
    across key versions or feature namespaces.
    """
    if not secret or len(secret.strip()) < 32:
        raise ValueError("HMAC secret must be at least 32 characters.")
    if key_version < 1:
        raise ValueError("HMAC key_version must be >= 1.")
    payload = f"exact:v{key_version}:{canonical_text}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def compute_template_hmac(scrubbed_content: str, *, secret: str, key_version: int) -> str:
    """
    Compute an opaque keyed HMAC-SHA256 digest of PII-scrubbed structural content.

    Stored in `crowdshield_clusters.template_signature` so NO readable raw or
    scrubbed message text is ever persisted to the database.
    """
    if not secret or len(secret.strip()) < 32:
        raise ValueError("HMAC secret must be at least 32 characters.")
    if key_version < 1:
        raise ValueError("HMAC key_version must be >= 1.")
    payload = f"tpl:v{key_version}:{scrubbed_content}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def compute_feature_hmac(prefix: str, feature: str, *, secret: str, key_version: int) -> str:
    """
    Compute a compact opaque keyed HMAC digest for a similarity token or char n-gram.

    Example output: ``w:4a8f91c0d2e3b4f5`` (word) or ``g:71c9...`` (char 4-gram).
    No readable words, names, or character sequences are stored.
    """
    payload = f"feat:{prefix}:v{key_version}:{feature}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"{prefix}:{digest[:16]}"


def digests_equal(a: str, b: str) -> bool:
    """Constant-time equality check for hex/opaque HMAC digests."""
    return hmac.compare_digest(a.encode("ascii", "ignore"), b.encode("ascii", "ignore"))
