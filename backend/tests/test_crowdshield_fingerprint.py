import re

from app.schemas.scan import ScanRequest
from app.services.analysis.mock_provider import MockRuleAnalysisProvider
from app.services.crowdshield.fingerprint import (
    canonicalize_exact_text,
    compute_exact_fingerprint,
    digests_equal,
)
from app.services.crowdshield.privacy import scrub_text_for_similarity
from app.services.crowdshield.similarity import (
    build_opaque_payload,
    score_similarity,
)

TEST_SECRET_V1 = "a" * 64
TEST_SECRET_V2 = "b" * 64
ANALYZER = MockRuleAnalysisProvider()

BASE_JOB_SCAM = (
    "Congratulations! Dear Rahul, you have been selected for a work-from-home job. "
    "Pay ₹499 registration fees to payjobs@okaxis or contact Suresh Kumar on +91 98765 43210 "
    "via https://bit.ly/job-offer-1 for immediate activation. Limited vacancies available!"
)

BASE_KYC_SCAM = (
    "URGENT: Dear valued customer, your SBI KYC has expired today. "
    "Your account will be blocked immediately. Update KYC at https://bit.ly/sbi-kyc-fix "
    "or call +91 99887 76655 with fee ₹500 to avoid suspension."
)


def _analyze_and_build(msg: str, secret: str = TEST_SECRET_V1, key_version: int = 1):
    res = ANALYZER.analyze(ScanRequest(message=msg, consent=True))
    tactics = [t.name for t in res.detected_tactics]
    payload = build_opaque_payload(
        msg,
        tactic_names=tactics,
        risk_level=res.risk_level,
        secret=secret,
        key_version=key_version,
    )
    return res, payload


def test_exact_canonicalization_and_versioned_hmac_fingerprinting():
    m1 = "  URGENT!\u200b Your SBI KYC expired.\nPlease  verify now! "
    m2 = "urgent! your sbi kyc expired. please verify now"
    c1 = canonicalize_exact_text(m1)
    c2 = canonicalize_exact_text(m2)
    assert c1 == c2

    fp1 = compute_exact_fingerprint(c1, secret=TEST_SECRET_V1, key_version=1)
    fp2 = compute_exact_fingerprint(c2, secret=TEST_SECRET_V1, key_version=1)
    fp_v2 = compute_exact_fingerprint(c1, secret=TEST_SECRET_V1, key_version=2)
    fp_other_secret = compute_exact_fingerprint(c1, secret=TEST_SECRET_V2, key_version=1)

    assert re.fullmatch(r"[0-9a-f]{64}", fp1)
    assert digests_equal(fp1, fp2)
    assert not digests_equal(fp1, fp_v2)  # domain separation by key version
    assert not digests_equal(fp1, fp_other_secret)


def test_opaque_payload_contains_zero_readable_raw_or_scrubbed_text():
    _, payload = _analyze_and_build(BASE_JOB_SCAM)
    assert re.fullmatch(r"[0-9a-f]{64}", payload.exact_fingerprint)
    assert re.fullmatch(r"[0-9a-f]{64}", payload.template_signature)
    assert len(payload.feature_hashes) > 0

    for feat in payload.feature_hashes:
        assert re.fullmatch(r"[wg]:[0-9a-f]{16}", feat), f"Non-opaque feature: {feat!r}"

    serialized = f"{payload.exact_fingerprint} {payload.template_signature} {' '.join(payload.feature_hashes)}"
    for forbidden in (
        "Rahul", "rahul", "Suresh", "Kumar", "98765", "payjobs", "okaxis",
        "499", "bit.ly", "job-offer", "registration", "vacancies", "<NAME>", "<PHONE>",
    ):
        assert forbidden not in serialized


def test_pii_scrubbing_handles_greeting_sentence_initial_lowercase_and_mid_sentence_names():
    msg_a = (
        "Ramesh Sharma sent you a note. Dear Rahul, please contact suresh on +91 98765 43210 "
        "or email hr@fakejob.in and pay ₹499 to payjobs@okaxis. Name: Anita Verma, "
        "PAN ABCDE1234F, IFSC SBIN0001234, ref: TXN998877, Aadhaar 1234 5678 9012. "
        "Please tell ravi before clicking https://bit.ly/job1 today."
    )
    scrubbed_a = scrub_text_for_similarity(msg_a, risk_level="HIGH")

    for pii in (
        "ramesh", "sharma", "rahul", "suresh", "anita", "verma", "ravi",
        "98765", "43210", "hr@fakejob.in", "499", "payjobs@okaxis",
        "abcde1234f", "sbin0001234", "txn998877", "1234 5678 9012", "bit.ly/job1",
    ):
        assert pii not in scrubbed_a.scrubbed_text.lower(), f"PII leaked in scrubbed text: {pii}"
        assert pii not in scrubbed_a.content_only_text.lower(), f"PII leaked in content text: {pii}"
        assert pii not in scrubbed_a.content_tokens, f"PII leaked in tokens: {pii}"


def test_pii_heavy_and_generic_messages_rejected_conservatively():
    rejected_samples = [
        ("HIGH", "Please check your account immediately."),
        ("LOW", "Thank you for your message."),
        ("MEDIUM", "Pay ₹500 to ravi@upi now."),
        ("HIGH", "Hi Rahul call 9876543210 ref 123456 email a@b.co https://bit.ly/x"),
        ("INCONCLUSIVE", "Urgent, please check right away and confirm."),
        (
            "MEDIUM",
            "Ramesh called Priya about Vikram meeting Kiran with Deepak and Arjun today for the note.",
        ),
    ]
    for risk_level, text in rejected_samples:
        scrubbed = scrub_text_for_similarity(text, risk_level=risk_level)
        assert scrubbed.similarity_eligible is False, (
            f"Expected ineligible for {text!r}, got eligible (tokens={scrubbed.content_tokens}, "
            f"placeholders={scrubbed.placeholder_count}, names={scrubbed.name_mask_count})"
        )


def test_similarity_validation_matrix_and_threshold_separation():
    _, base_job = _analyze_and_build(BASE_JOB_SCAM)
    _, base_kyc = _analyze_and_build(BASE_KYC_SCAM)

    # Variants expected to match as SIMILAR (never EXACT).
    variants = [
        (
            "changed_phone",
            BASE_JOB_SCAM.replace("+91 98765 43210", "+91 81234 56789"),
        ),
        (
            "changed_upi",
            BASE_JOB_SCAM.replace("payjobs@okaxis", "hrdesk99@ybl"),
        ),
        (
            "changed_amount",
            BASE_JOB_SCAM.replace("₹499", "Rs. 1,499"),
        ),
        (
            "changed_names_greeting_and_mid_sentence",
            BASE_JOB_SCAM.replace("Rahul", "Priya").replace("Suresh Kumar", "Anita Verma"),
        ),
        (
            "changed_url",
            BASE_JOB_SCAM.replace("https://bit.ly/job-offer-1", "https://tinyurl.com/work-apply-9"),
        ),
        (
            "multi_entity_swap",
            (
                "Congratulations! Dear Kiran, you have been selected for a work-from-home job. "
                "Pay INR 1299 registration fees to careers@ybl or contact Vikram Nair on +91 90000 11111 "
                "via https://rb.gy/apply-now for immediate activation. Limited vacancies available!"
            ),
        ),
        (
            "minor_wording_and_ocr_variation",
            (
                "Congratulations! Dear Priya, you have been selected for a work from home job. "
                "Pay ₹999 registration fee to desk@okicici or contact Anita on +91 91234 56780 "
                "via https://bit.ly/offer-2 for immediate activation. Limited vacancies available."
            ),
        ),
    ]

    variant_scores: list[tuple[str, float, bool]] = []
    for label, text in variants:
        _, cand = _analyze_and_build(text)
        assert not digests_equal(base_job.exact_fingerprint, cand.exact_fingerprint), label
        score = score_similarity(
            cand,
            candidate_template_signature=base_job.template_signature,
            candidate_feature_hashes=base_job.feature_hashes,
            candidate_tactics=base_job.tactic_signature,
            threshold=0.72,
        )
        variant_scores.append((label, score.composite_score, score.matched))
        assert score.matched is True, f"Variant {label} failed to match: {score}"

    # Unrelated & generic messages expected to NOT match base_job.
    non_matches = [
        ("bank_kyc_scam_with_shared_pii_types", BASE_KYC_SCAM),
        (
            "digital_arrest_scam",
            "CBI officer notice: Digital arrest warrant issued for your Aadhaar misuse. "
            "Do not tell your family and stay on the call. Pay ₹25000 clearance fee via https://bit.ly/cbi-pay!",
        ),
        (
            "harmless_college_message",
            "Hey team, please remember we are meeting near the library at 5 PM tomorrow "
            "to finalize our project presentation slides and rehearse our talk together.",
        ),
        (
            "generic_short_warning",
            "Please check your account immediately and verify your details.",
        ),
        (
            "different_scam_same_placeholders",
            "Dear Rohit, your parcel was seized at customs. Pay ₹1500 to parcel@ybl or call "
            "+91 77777 66666 via https://tinyurl.com/parcel-fee to release delivery.",
        ),
    ]

    non_match_scores: list[tuple[str, float, bool]] = []
    for label, text in non_matches:
        _, cand = _analyze_and_build(text)
        score = score_similarity(
            cand,
            candidate_template_signature=base_job.template_signature,
            candidate_feature_hashes=base_job.feature_hashes,
            candidate_tactics=base_job.tactic_signature,
            threshold=0.72,
        )
        non_match_scores.append((label, score.composite_score, score.matched))
        assert score.matched is False, f"False match for {label}: {score}"

    # Confirm bank KYC also rejects job scam cleanly.
    rev = score_similarity(
        base_job,
        candidate_template_signature=base_kyc.template_signature,
        candidate_feature_hashes=base_kyc.feature_hashes,
        candidate_tactics=base_kyc.tactic_signature,
        threshold=0.72,
    )
    assert rev.matched is False

    min_variant = min(s for _, s, _ in variant_scores)
    max_non_match = max(s for _, s, _ in non_match_scores)
    print("\n--- CrowdShield Similarity Matrix (threshold=0.72) ---")
    for label, sc, ok in variant_scores:
        print(f"  MATCH    {label:<40} score={sc:.4f} matched={ok}")
    for label, sc, ok in non_match_scores:
        print(f"  NO_MATCH {label:<40} score={sc:.4f} matched={ok}")
    print(f"  Separation gap: min_variant={min_variant:.4f} vs max_non_match={max_non_match:.4f}")
    assert min_variant - max_non_match >= 0.30
