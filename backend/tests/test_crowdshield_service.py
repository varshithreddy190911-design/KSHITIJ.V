from unittest.mock import MagicMock, patch
from uuid import uuid4

import httpx

from app.core.config import Settings
from app.schemas.scan import ScanRequest
from app.services.analysis.mock_provider import MockRuleAnalysisProvider
from app.services.crowdshield.fingerprint import (
    canonicalize_exact_text,
    compute_exact_fingerprint,
)
from app.services.crowdshield.repository import (
    CrowdShieldUnavailableError,
    InMemoryCrowdShieldRepository,
)
from app.services.crowdshield.service import CrowdShieldService, derive_scam_category
from app.services.crowdshield.supabase_repository import SupabaseCrowdShieldRepository

SECRET_V1 = "1" * 64
SECRET_V2 = "2" * 64
ANALYZER = MockRuleAnalysisProvider()

JOB_MSG = (
    "Congratulations! You have been selected for a work-from-home job. "
    "Pay ₹499 registration fees immediately to activate your account. "
    "Limited vacancies available!"
)


def _settings(**overrides) -> Settings:
    defaults = dict(
        environment="development",
        crowdshield_enabled=True,
        supabase_url="https://example.supabase.co",
        supabase_publishable_key="pub-key-placeholder-0000000000",
        supabase_service_role_key="svc-key-placeholder-0000000000",
        crowdshield_hmac_secret=SECRET_V1,
        crowdshield_hmac_key_version=1,
    )
    defaults.update(overrides)
    return Settings(**defaults)


def test_derive_scam_category_prioritizes_highest_severity_rule():
    otp_analysis = ANALYZER.analyze(
        ScanRequest(
            message="URGENT: Share your OTP immediately or your SBI account will be blocked.",
            consent=True,
        )
    )
    assert derive_scam_category(otp_analysis) == "credential_theft"

    harmless = ANALYZER.analyze(
        ScanRequest(message="Are we meeting near the library at 5 PM tomorrow?", consent=True)
    )
    assert derive_scam_category(harmless) == "general"


def test_dual_key_rotation_lookup_and_collision_safety():
    repo = InMemoryCrowdShieldRepository()
    svc_v1 = CrowdShieldService(_settings(crowdshield_hmac_secret=SECRET_V1, crowdshield_hmac_key_version=1), repo)
    u1, u2 = uuid4(), uuid4()
    analysis = ANALYZER.analyze(ScanRequest(message=JOB_MSG, consent=True))

    c1 = svc_v1.contribute(
        user_id=u1, message=JOB_MSG, analysis=analysis, source_type="text_scan", community_consent=True
    )
    c2 = svc_v1.contribute(
        user_id=u2, message=JOB_MSG, analysis=analysis, source_type="text_scan", community_consent=True
    )
    assert c1.cluster_id == c2.cluster_id
    assert c2.distinct_users == 2

    # Switch to v2 secret while keeping v1 as previous key -> read-only lookup STILL finds exact match!
    svc_v2 = CrowdShieldService(
        _settings(
            crowdshield_hmac_secret=SECRET_V2,
            crowdshield_hmac_key_version=2,
            crowdshield_previous_hmac_secret=SECRET_V1,
            crowdshield_previous_hmac_key_version=1,
        ),
        repo,
    )
    match = svc_v2.match_read_only(message=JOB_MSG, analysis=analysis)
    assert match.status == "matched"
    assert match.match_type == "exact"
    assert match.cluster_id == c1.cluster_id

    # Create a second cluster already holding the target v2 fingerprint to simulate convergence collision.
    other_msg = "Different message placeholder for collision test with enough length to pass checks."
    other_analysis = ANALYZER.analyze(ScanRequest(message=other_msg, consent=True))
    other_c = svc_v2.contribute(
        user_id=u1, message=other_msg, analysis=other_analysis, source_type="text_scan", community_consent=True
    )
    colliding_fp = repo.clusters[other_c.cluster_id].exact_fingerprint

    outcome = svc_v2.safe_rotate_cluster_key(
        cluster_id=c1.cluster_id,
        new_key_version=2,
        new_exact_fingerprint=colliding_fp,
    )
    assert outcome == "collision"
    # Confirm neither cluster was overwritten!
    assert repo.clusters[c1.cluster_id].hmac_key_version == 1
    assert repo.clusters[other_c.cluster_id].exact_fingerprint == colliding_fp

    # Valid non-colliding rotation succeeds and keeps previous digest.
    new_v2_fp = compute_exact_fingerprint(
        canonicalize_exact_text(JOB_MSG), secret=SECRET_V2, key_version=2
    )
    assert (
        svc_v2.safe_rotate_cluster_key(
            cluster_id=c1.cluster_id,
            new_key_version=2,
            new_exact_fingerprint=new_v2_fp,
        )
        == "rotated"
    )
    assert repo.clusters[c1.cluster_id].hmac_key_version == 2
    assert repo.clusters[c1.cluster_id].previous_hmac_key_version == 1


def test_match_read_only_fails_open_when_repository_times_out():
    class _TimeoutRepo(InMemoryCrowdShieldRepository):
        def find_by_exact_fingerprint(self, **kwargs):
            raise CrowdShieldUnavailableError("Timed out")

    svc = CrowdShieldService(_settings(), _TimeoutRepo())
    analysis = ANALYZER.analyze(ScanRequest(message=JOB_MSG, consent=True))
    res = svc.match_read_only(message=JOB_MSG, analysis=analysis, fail_open=True)
    assert res.status == "unavailable"


def test_supabase_repository_uses_service_role_and_maps_errors_safely():
    settings = _settings()
    repo = SupabaseCrowdShieldRepository(settings)

    mock_client = MagicMock()
    mock_resp = MagicMock(spec=httpx.Response)
    mock_resp.status_code = 409
    mock_resp.json.return_value = {"code": "23505", "message": "secret_internal_detail"}
    mock_client.__enter__.return_value.post.return_value = mock_resp

    with patch("app.services.crowdshield.supabase_repository.httpx.Client", return_value=mock_client):
        try:
            repo.rotate_cluster_fingerprint(
                cluster_id=uuid4(),
                new_key_version=2,
                new_exact_fingerprint="c" * 64,
            )
            assert False, "Expected CrowdShieldConflictError"
        except Exception as exc:
            assert type(exc).__name__ == "CrowdShieldConflictError"
            assert "secret_internal_detail" not in str(exc)

    call_kwargs = mock_client.__enter__.return_value.post.call_args.kwargs
    assert call_kwargs["headers"]["apikey"] == settings.supabase_service_role_key
    assert call_kwargs["headers"]["Authorization"] == f"Bearer {settings.supabase_service_role_key}"
