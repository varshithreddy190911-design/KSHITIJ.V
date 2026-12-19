from dataclasses import dataclass

from app.services.crowdshield.fingerprint import (
    canonicalize_exact_text,
    compute_exact_fingerprint,
    compute_feature_hmac,
    compute_template_hmac,
    digests_equal,
)
from app.services.crowdshield.privacy import ScrubbedRepresentation, scrub_text_for_similarity

# Initial conservative heuristic sub-thresholds (pending empirical calibration via validation matrix).
DEFAULT_SIMILARITY_THRESHOLD = 0.72
MIN_CHAR_4GRAM_JACCARD = 0.50
MIN_WORD_JACCARD = 0.45

# Composite weights summing to 1.0.
WEIGHT_CHAR_4GRAM = 0.45
WEIGHT_WORD = 0.40
WEIGHT_TACTIC = 0.15

# Cap stored opaque feature hashes to keep cluster rows compact.
MAX_WORD_FEATURES = 128
MAX_CHAR_4GRAM_FEATURES = 256


@dataclass(frozen=True)
class PreparedCrowdShieldPayload:
    """
    Fully opaque, privacy-preserving representation safe to persist in Supabase.

    Contains NO readable raw text and NO readable scrubbed text.
    """

    hmac_key_version: int
    exact_fingerprint: str
    template_signature: str  # Opaque keyed HMAC-SHA256 hex digest (64 chars)
    feature_hashes: tuple[str, ...]  # Sorted opaque `w:...` and `g:...` keyed HMAC digests
    tactic_signature: tuple[str, ...]  # Sorted Scam DNA tactic names
    similarity_eligible: bool
    ineligible_reason: str | None


@dataclass(frozen=True)
class SimilarityScoreBreakdown:
    """Detailed internal scores used for matching and threshold calibration tests."""

    template_hmac_match: bool
    word_jaccard: float
    char_4gram_jaccard: float
    tactic_jaccard: float
    composite_score: float
    matched: bool


def _extract_char_4grams(content_only_text: str) -> set[str]:
    compact = content_only_text.strip()
    if len(compact) < 4:
        return set()
    return {compact[i : i + 4] for i in range(len(compact) - 3)}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 0.0
    union = a | b
    if not union:
        return 0.0
    return len(a & b) / len(union)


def _split_features(feature_hashes: tuple[str, ...] | list[str]) -> tuple[set[str], set[str]]:
    words: set[str] = set()
    grams: set[str] = set()
    for item in feature_hashes:
        if item.startswith("w:"):
            words.add(item)
        elif item.startswith("g:"):
            grams.add(item)
    return words, grams


def build_opaque_payload(
    message: str,
    *,
    tactic_names: list[str] | tuple[str, ...],
    risk_level: str,
    secret: str,
    key_version: int,
) -> PreparedCrowdShieldPayload:
    """
    Build strictly opaque keyed HMAC signatures from a raw message in memory.

    Neither the raw message nor the scrubbed template text leaves this function.
    """
    canonical_exact = canonicalize_exact_text(message)
    exact_fp = compute_exact_fingerprint(canonical_exact, secret=secret, key_version=key_version)

    scrubbed: ScrubbedRepresentation = scrub_text_for_similarity(message, risk_level=risk_level)
    sorted_tactics = tuple(sorted({t.strip() for t in tactic_names if t and t.strip()}))

    # Even when ineligible for similarity matching, store an opaque keyed HMAC in
    # template_signature (never readable text!) and an empty feature list so it cannot
    # participate in fuzzy grouping.
    if not scrubbed.similarity_eligible:
        opaque_tpl = compute_template_hmac(
            f"ineligible:{exact_fp}", secret=secret, key_version=key_version
        )
        return PreparedCrowdShieldPayload(
            hmac_key_version=key_version,
            exact_fingerprint=exact_fp,
            template_signature=opaque_tpl,
            feature_hashes=(),
            tactic_signature=sorted_tactics,
            similarity_eligible=False,
            ineligible_reason=scrubbed.ineligible_reason,
        )

    opaque_tpl = compute_template_hmac(
        scrubbed.scrubbed_text, secret=secret, key_version=key_version
    )

    word_hashes = sorted(
        compute_feature_hmac("w", tok, secret=secret, key_version=key_version)
        for tok in scrubbed.content_tokens
    )[:MAX_WORD_FEATURES]

    grams = _extract_char_4grams(scrubbed.content_only_text)
    gram_hashes = sorted(
        compute_feature_hmac("g", g, secret=secret, key_version=key_version)
        for g in grams
    )[:MAX_CHAR_4GRAM_FEATURES]

    features = tuple(sorted({*word_hashes, *gram_hashes}))
    return PreparedCrowdShieldPayload(
        hmac_key_version=key_version,
        exact_fingerprint=exact_fp,
        template_signature=opaque_tpl,
        feature_hashes=features,
        tactic_signature=sorted_tactics,
        similarity_eligible=True,
        ineligible_reason=None,
    )


def score_similarity(
    query: PreparedCrowdShieldPayload,
    *,
    candidate_template_signature: str,
    candidate_feature_hashes: list[str] | tuple[str, ...],
    candidate_tactics: list[str] | tuple[str, ...],
    threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
) -> SimilarityScoreBreakdown:
    """
    Compare a query payload against an existing cluster using ONLY opaque keyed HMAC digests
    and tactic sets (no readable text required).
    """
    if not query.similarity_eligible or not candidate_feature_hashes:
        return SimilarityScoreBreakdown(
            template_hmac_match=False,
            word_jaccard=0.0,
            char_4gram_jaccard=0.0,
            tactic_jaccard=0.0,
            composite_score=0.0,
            matched=False,
        )

    # Identical PII-scrubbed template HMAC (with different exact_fingerprint) = modified variant
    # (e.g., only phone, UPI, amount, URL, or name swapped).
    if digests_equal(query.template_signature, candidate_template_signature):
        return SimilarityScoreBreakdown(
            template_hmac_match=True,
            word_jaccard=1.0,
            char_4gram_jaccard=1.0,
            tactic_jaccard=1.0,
            composite_score=1.0,
            matched=True,
        )

    q_words, q_grams = _split_features(query.feature_hashes)
    c_words, c_grams = _split_features(candidate_feature_hashes)
    if not q_words or not c_words or not q_grams or not c_grams:
        return SimilarityScoreBreakdown(
            template_hmac_match=False,
            word_jaccard=0.0,
            char_4gram_jaccard=0.0,
            tactic_jaccard=0.0,
            composite_score=0.0,
            matched=False,
        )

    word_sim = _jaccard(q_words, c_words)
    gram_sim = _jaccard(q_grams, c_grams)
    q_tactics = set(query.tactic_signature)
    c_tactics = {t.strip() for t in candidate_tactics if t and t.strip()}
    tactic_sim = _jaccard(q_tactics, c_tactics)

    composite = (
        WEIGHT_CHAR_4GRAM * gram_sim
        + WEIGHT_WORD * word_sim
        + WEIGHT_TACTIC * tactic_sim
    )

    # Guard: when both messages have detected tactics, require >= 1 shared tactic.
    has_required_tactic_overlap = True
    if q_tactics and c_tactics and not (q_tactics & c_tactics):
        has_required_tactic_overlap = False

    matched = (
        has_required_tactic_overlap
        and composite >= threshold
        and gram_sim >= MIN_CHAR_4GRAM_JACCARD
        and word_sim >= MIN_WORD_JACCARD
    )
    return SimilarityScoreBreakdown(
        template_hmac_match=False,
        word_jaccard=round(word_sim, 4),
        char_4gram_jaccard=round(gram_sim, 4),
        tactic_jaccard=round(tactic_sim, 4),
        composite_score=round(composite, 4),
        matched=matched,
    )
