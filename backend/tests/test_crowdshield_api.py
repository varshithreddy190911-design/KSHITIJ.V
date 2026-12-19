import io
import logging
from unittest.mock import MagicMock, patch
from uuid import UUID, uuid4

import httpx
from fastapi.testclient import TestClient
from PIL import Image

from app.core.auth import (
    AuthenticatedUser,
    HttpSupabaseAuthVerifier,
    InvalidTokenError,
)
from app.core.config import Settings
from app.main import create_app
from app.schemas.screenshot import OcrResult
from app.services.crowdshield.repository import (
    CrowdShieldUnavailableError,
    InMemoryCrowdShieldRepository,
)
from app.services.crowdshield.service import CrowdShieldService
from app.services.screenshot.ocr import OcrProvider

TEST_SECRET = "s" * 64
USER_A = UUID("11111111-1111-1111-1111-111111111111")
USER_B = UUID("22222222-2222-2222-2222-222222222222")
TOKEN_A = "valid-jwt-token-user-a"
TOKEN_B = "valid-jwt-token-user-b"

JOB_SCAM_A = (
    "Congratulations! Dear Rahul, you have been selected for a work-from-home job. "
    "Pay ₹499 registration fees to payjobs@okaxis or contact Suresh Kumar on +91 98765 43210 "
    "via https://bit.ly/job-offer-1 for immediate activation. Limited vacancies available!"
)
JOB_SCAM_VARIANT = (
    "Congratulations! Dear Priya, you have been selected for a work-from-home job. "
    "Pay Rs. 1,299 registration fees to hrdesk99@ybl or contact Anita Verma on +91 81234 56789 "
    "via https://tinyurl.com/work-apply-9 for immediate activation. Limited vacancies available!"
)


class _FakeAuthVerifier:
    def __init__(self, tokens: dict[str, UUID]):
        self._tokens = tokens

    def verify_bearer_token(self, token: str) -> AuthenticatedUser:
        uid = self._tokens.get(token)
        if uid is None:
            raise InvalidTokenError("Invalid or expired session token.")
        return AuthenticatedUser(user_id=uid)


class _FakeOcrProvider(OcrProvider):
    name = "fake_local_ocr"

    def __init__(self, text: str, succeeded: bool = True):
        self._text = text
        self._succeeded = succeeded

    def extract_text(self, image: Image.Image, *, language: str = "en") -> OcrResult:
        return OcrResult(
            extracted_text=self._text,
            character_count=len(self._text),
            engine="fake_local_ocr",
            language_requested=language,
            language_used="eng",
            ocr_succeeded=self._succeeded,
            warnings=[] if self._succeeded else ["No readable text found."],
        )


def _png_bytes() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (80, 40), color=(255, 255, 255)).save(buf, format="PNG")
    return buf.getvalue()


def _make_configured_app(
    *,
    repo: InMemoryCrowdShieldRepository | None = None,
    ocr_provider: OcrProvider | None = None,
    **overrides,
):
    defaults = dict(
        environment="development",
        crowdshield_enabled=True,
        supabase_url="https://example.supabase.co",
        supabase_publishable_key="pub-key-placeholder-0000000000",
        supabase_service_role_key="svc-key-secret-value-000000000",
        crowdshield_hmac_secret=TEST_SECRET,
        crowdshield_hmac_key_version=1,
        crowdshield_report_cooldown_seconds=3600,
    )
    defaults.update(overrides)
    settings = Settings(**defaults)
    app = create_app(settings)
    mem_repo = repo if repo is not None else InMemoryCrowdShieldRepository()
    app.state.crowdshield_service = CrowdShieldService(settings, mem_repo)
    app.state.auth_verifier = _FakeAuthVerifier({TOKEN_A: USER_A, TOKEN_B: USER_B})
    if ocr_provider is not None:
        app.state.ocr_provider = ocr_provider
    return TestClient(app), mem_repo, settings


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_unconfigured_mode_returns_503_and_scans_still_work_fail_open():
    settings = Settings(environment="development", crowdshield_enabled=False)
    client = TestClient(create_app(settings))

    assert client.get("/api/v1/crowdshield/stats").status_code == 503
    assert client.get("/api/v1/crowdshield/clusters").status_code == 503
    assert client.post("/api/v1/crowdshield/match", json={"message": JOB_SCAM_A}).status_code == 503

    scan_res = client.post("/api/v1/scan", json={"message": JOB_SCAM_A, "consent": True})
    assert scan_res.status_code == 200
    body = scan_res.json()
    assert body["risk_level"] == "HIGH"
    assert body["crowdshield"]["status"] == "unavailable"


def test_auth_verifier_uses_publishable_key_not_service_role_and_disables_redirects():
    settings = Settings(
        environment="development",
        crowdshield_enabled=True,
        supabase_url="https://example.supabase.co",
        supabase_publishable_key="pub-key-least-privilege-123456",
        supabase_service_role_key="svc-key-never-for-auth-123456",
        crowdshield_hmac_secret=TEST_SECRET,
    )
    verifier = HttpSupabaseAuthVerifier(settings)
    mock_client = MagicMock()
    mock_resp = MagicMock(spec=httpx.Response)
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"id": str(USER_A), "email": "alice@example.com"}
    mock_client.__enter__.return_value.get.return_value = mock_resp

    with patch("app.core.auth.httpx.Client", return_value=mock_client) as ctor:
        user = verifier.verify_bearer_token(TOKEN_A)
    assert user.user_id == USER_A
    assert ctor.call_args.kwargs["follow_redirects"] is False
    sent_headers = mock_client.__enter__.return_value.get.call_args.kwargs["headers"]
    assert sent_headers["apikey"] == "pub-key-least-privilege-123456"
    assert "svc-key-never-for-auth" not in str(sent_headers)


def test_invalid_jwt_and_missing_consent_rejected():
    client, _, _ = _make_configured_app()

    # Missing JWT -> 401
    assert client.post(
        "/api/v1/crowdshield/contribute",
        json={"message": JOB_SCAM_A, "community_consent": True},
    ).status_code == 401
    # Invalid JWT -> 401
    assert client.post(
        "/api/v1/crowdshield/contribute",
        json={"message": JOB_SCAM_A, "community_consent": True},
        headers=_auth("bogus-token"),
    ).status_code == 401
    # Missing Bearer prefix -> 401
    assert client.post(
        "/api/v1/crowdshield/contribute",
        json={"message": JOB_SCAM_A, "community_consent": True},
        headers={"Authorization": TOKEN_A},
    ).status_code == 401
    assert client.delete("/api/v1/crowdshield/my-contributions").status_code == 401
    assert client.post(
        "/api/v1/crowdshield/feedback",
        json={"cluster_id": str(uuid4()), "warning_helpful": True},
    ).status_code == 401

    # Missing explicit community_consent -> 422
    assert client.post(
        "/api/v1/crowdshield/contribute",
        json={"message": JOB_SCAM_A, "community_consent": False},
        headers=_auth(TOKEN_A),
    ).status_code == 422

    # Unforgeable provenance: client-claimed screenshot_ocr rejected on standalone /contribute -> 422
    res_spoof = client.post(
        "/api/v1/crowdshield/contribute",
        json={
            "message": JOB_SCAM_A,
            "community_consent": True,
            "source_type": "screenshot_ocr",
        },
        headers=_auth(TOKEN_A),
    )
    assert res_spoof.status_code == 422


def test_two_user_exact_similar_privacy_threshold_dedup_and_no_leaks(caplog):
    client, repo, settings = _make_configured_app()

    with caplog.at_level(logging.INFO, logger="phishguard"):
        # User A contributes -> private confirmation only; hidden from public views!
        r1 = client.post(
            "/api/v1/crowdshield/contribute",
            json={"message": JOB_SCAM_A, "community_consent": True},
            headers=_auth(TOKEN_A),
        )
        assert r1.status_code == 200
        c1 = r1.json()
        assert c1["match_type"] == "new"
        assert c1["report_recorded"] is True
        assert c1["is_new_distinct_user"] is True
        assert c1["total_reports"] == 1
        assert c1["distinct_users"] == 1
        assert c1["visible_publicly"] is False

        # Repeat submission by User A within cooldown -> suppressed, distinct_users stays 1!
        r1_dup = client.post(
            "/api/v1/crowdshield/contribute",
            json={"message": JOB_SCAM_A, "community_consent": True},
            headers=_auth(TOKEN_A),
        )
        assert r1_dup.status_code == 200
        assert r1_dup.json()["report_recorded"] is False
        assert r1_dup.json()["is_new_distinct_user"] is False
        assert r1_dup.json()["total_reports"] == 1
        assert r1_dup.json()["distinct_users"] == 1

        # Public listing, stats, match, and scan MUST hide the single-user cluster!
        assert client.get("/api/v1/crowdshield/clusters").json()["items"] == []
        stats_1 = client.get("/api/v1/crowdshield/stats").json()
        assert stats_1["active_patterns"] == 0
        assert stats_1["total_reports"] == 0
        assert stats_1["distinct_contributors"] == 0
        assert client.post("/api/v1/crowdshield/match", json={"message": JOB_SCAM_A}).json()["status"] == "no_match"
        scan_1 = client.post("/api/v1/scan", json={"message": JOB_SCAM_A, "consent": True}).json()
        assert scan_1["crowdshield"]["status"] == "no_match"

        # User B contributes EXACT same scam -> becomes publicly visible (distinct_users=2)!
        r2 = client.post(
            "/api/v1/crowdshield/contribute",
            json={"message": JOB_SCAM_A, "community_consent": True},
            headers=_auth(USER_B and TOKEN_B),
        )
        assert r2.status_code == 200
        c2 = r2.json()
        assert c2["cluster_id"] == c1["cluster_id"]
        assert c2["match_type"] == "exact"
        assert c2["total_reports"] == 2
        assert c2["distinct_users"] == 2
        assert c2["visible_publicly"] is True

        # Read-only /scan now reports EXACT match automatically without storing a 3rd report!
        scan_2 = client.post("/api/v1/scan", json={"message": JOB_SCAM_A, "consent": True}).json()
        assert scan_2["risk_level"] == "HIGH"  # fresh analysis still ran
        assert scan_2["crowdshield"]["status"] == "matched"
        assert scan_2["crowdshield"]["match_type"] == "exact"
        assert scan_2["crowdshield"]["total_reports"] == 2
        assert scan_2["crowdshield"]["distinct_users"] == 2
        assert len(repo.reports) == 2

        # Variant with changed phone/UPI/amount/URL/name matches as SIMILAR (never EXACT)!
        var_match = client.post("/api/v1/crowdshield/match", json={"message": JOB_SCAM_VARIANT}).json()
        assert var_match["status"] == "matched"
        assert var_match["match_type"] == "similar"
        assert var_match["cluster_id"] == c1["cluster_id"]

        # Public cluster listing & responses must NEVER expose raw text, hashes, templates, user IDs, or secrets!
        clusters_text = client.get("/api/v1/crowdshield/clusters").text
        stats_text = client.get("/api/v1/crowdshield/stats").text
        combined_text = clusters_text + stats_text + str(scan_2["crowdshield"]) + " ".join(r.getMessage() for r in caplog.records)
        stored_cluster = repo.clusters[UUID(c1["cluster_id"])]
        for forbidden in (
            "Rahul", "Suresh", "payjobs@okaxis", "98765", "bit.ly/job-offer-1",
            str(USER_A), str(USER_B), TOKEN_A, TOKEN_B, TEST_SECRET,
            settings.supabase_service_role_key, stored_cluster.exact_fingerprint,
            stored_cluster.template_signature,
        ):
            assert forbidden not in combined_text, f"Sensitive value leaked: {forbidden!r}"


def test_screenshot_inline_ocr_contribution_provenance_and_privacy():
    fake_ocr = _FakeOcrProvider(JOB_SCAM_A, succeeded=True)
    client, repo, _ = _make_configured_app(ocr_provider=fake_ocr)

    # Normal public screenshot scan (community_consent=false) works without JWT and stores nothing.
    pub_res = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("shot.png", _png_bytes(), "image/png")},
        data={"consent": "true", "community_consent": "false"},
    )
    assert pub_res.status_code == 200
    assert pub_res.json()["crowdshield_contribution"] is None
    assert len(repo.reports) == 0

    # community_consent=true WITHOUT JWT -> 401
    unauth_res = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("shot.png", _png_bytes(), "image/png")},
        data={"consent": "true", "community_consent": "true"},
    )
    assert unauth_res.status_code == 401
    assert len(repo.reports) == 0

    # community_consent=true WITH valid JWT -> server-attested screenshot_ocr contribution!
    contrib_res = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("private_shot.png", _png_bytes(), "image/png")},
        data={"consent": "true", "community_consent": "true"},
        headers=_auth(TOKEN_A),
    )
    assert contrib_res.status_code == 200
    contrib = contrib_res.json()["crowdshield_contribution"]
    assert contrib is not None
    assert contrib["source_type"] == "screenshot_ocr"
    assert contrib["total_reports"] == 1
    assert repo.reports[0].source_type == "screenshot_ocr"

    # Blank OCR image with community_consent=true MUST NOT contribute anything.
    client_blank, repo_blank, _ = _make_configured_app(
        ocr_provider=_FakeOcrProvider("", succeeded=False)
    )
    blank_res = client_blank.post(
        "/api/v1/screenshot-scan",
        files={"file": ("blank.png", _png_bytes(), "image/png")},
        data={"consent": "true", "community_consent": "true"},
        headers=_auth(TOKEN_A),
    )
    assert blank_res.status_code == 200
    assert blank_res.json()["analysis"] is None
    assert blank_res.json()["crowdshield_contribution"] is None
    assert len(repo_blank.reports) == 0


def test_feedback_deduplication_independent_suppression_and_delete_recomputation():
    client, repo, _ = _make_configured_app()

    # Two distinct users create a public cluster (distinct_users=2).
    cid = client.post(
        "/api/v1/crowdshield/contribute",
        json={"message": JOB_SCAM_A, "community_consent": True},
        headers=_auth(TOKEN_A),
    ).json()["cluster_id"]
    client.post(
        "/api/v1/crowdshield/contribute",
        json={"message": JOB_SCAM_A, "community_consent": True},
        headers=_auth(TOKEN_B),
    )

    # User A answers Q1 & Q2 only; User B answers Q1 only (and updates Q1 once).
    assert client.post(
        "/api/v1/crowdshield/feedback",
        json={"cluster_id": cid, "warning_helpful": True, "helped_recognize_scam": True},
        headers=_auth(TOKEN_A),
    ).status_code == 200
    assert client.post(
        "/api/v1/crowdshield/feedback",
        json={"cluster_id": cid, "warning_helpful": True},
        headers=_auth(TOKEN_B),
    ).status_code == 200
    # User B changes answer -> updates existing row (NO double-counting!)
    assert client.post(
        "/api/v1/crowdshield/feedback",
        json={"cluster_id": cid, "warning_helpful": False},
        headers=_auth(TOKEN_B),
    ).status_code == 200

    stats = client.get("/api/v1/crowdshield/stats").json()
    wh = stats["impact"]["warning_helpful"]
    hrs = stats["impact"]["helped_recognize_scam"]
    asa = stats["impact"]["avoided_suspicious_action"]

    # Q1 has 2 answers (1 yes, 1 no) -> 50.0% shown!
    assert wh == {"yes_count": 1, "no_count": 1, "answered_count": 2, "percentage": 50.0, "suppressed": False}
    # Q2 has only 1 answer -> MUST be suppressed!
    assert hrs == {"yes_count": None, "no_count": None, "answered_count": None, "percentage": None, "suppressed": True}
    # Q3 has 0 answers -> MUST be suppressed!
    assert asa == {"yes_count": None, "no_count": None, "answered_count": None, "percentage": None, "suppressed": True}

    # User A deletes own contributions -> User B's report & feedback remain untouched;
    # cluster drops to distinct_users=1 (hidden from public stats!).
    del_a = client.delete("/api/v1/crowdshield/my-contributions", headers=_auth(TOKEN_A))
    assert del_a.status_code == 200
    assert del_a.json() == {
        "reports_deleted": 1,
        "feedback_deleted": 1,
        "clusters_affected": 1,
        "clusters_removed": 0,
    }
    assert repo.clusters[UUID(cid)].distinct_users == 1
    assert len(repo.feedback) == 1
    assert client.get("/api/v1/crowdshield/stats").json()["active_patterns"] == 0

    # User B deletes own contributions -> empty cluster is removed completely!
    del_b = client.delete("/api/v1/crowdshield/my-contributions", headers=_auth(TOKEN_B))
    assert del_b.status_code == 200
    assert del_b.json()["clusters_removed"] == 1
    assert UUID(cid) not in repo.clusters
    assert len(repo.feedback) == 0


def test_rate_limiting_fail_open_and_cors_authorization_header():
    class _FailingRepo(InMemoryCrowdShieldRepository):
        def find_by_exact_fingerprint(self, **kwargs):
            raise CrowdShieldUnavailableError("DB down")

    client, _, _ = _make_configured_app(
        repo=_FailingRepo(),
        crowdshield_read_rate_limit_requests=2,
        crowdshield_read_rate_limit_window_seconds=60,
        cors_origins="http://localhost:5173",
    )

    # Scan fails open cleanly even when CrowdShield DB is down.
    scan = client.post("/api/v1/scan", json={"message": JOB_SCAM_A, "consent": True})
    assert scan.status_code == 200
    assert scan.json()["crowdshield"]["status"] == "unavailable"

    # Rate limit returns 429 + Retry-After on 3rd read call.
    assert client.get("/api/v1/crowdshield/stats").status_code == 200
    assert client.get("/api/v1/crowdshield/stats").status_code == 200
    third = client.get("/api/v1/crowdshield/stats")
    assert third.status_code == 429
    assert "Retry-After" in third.headers

    # CORS preflight allows Authorization header and DELETE method.
    preflight = client.options(
        "/api/v1/crowdshield/my-contributions",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "DELETE",
            "Access-Control-Request-Headers": "Authorization,Content-Type",
        },
    )
    assert preflight.status_code == 200
    assert "authorization" in preflight.headers.get("access-control-allow-headers", "").lower()
    assert "DELETE" in preflight.headers.get("access-control-allow-methods", "")


def test_screenshot_inline_rate_limit_blocks_before_auth_and_enforces_write_quota():
    # 1. Screenshot IP rate limit must block BEFORE invoking Supabase Auth verification.
    fake_verifier = _FakeAuthVerifier({TOKEN_A: USER_A})
    spy_verifier = MagicMock(wraps=fake_verifier.verify_bearer_token)
    client, _, _ = _make_configured_app(
        ocr_provider=_FakeOcrProvider(JOB_SCAM_A, succeeded=True),
        screenshot_rate_limit_requests=1,
        screenshot_rate_limit_window_seconds=60,
        crowdshield_write_rate_limit_requests=10,
        crowdshield_write_rate_limit_window_seconds=60,
    )
    client.app.state.auth_verifier.verify_bearer_token = spy_verifier

    first = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("shot1.png", _png_bytes(), "image/png")},
        data={"consent": "true", "community_consent": "true"},
        headers=_auth(TOKEN_A),
    )
    assert first.status_code == 200
    assert spy_verifier.call_count == 1

    second = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("shot2.png", _png_bytes(), "image/png")},
        data={"consent": "true", "community_consent": "true"},
        headers=_auth("bogus-token"),
    )
    assert second.status_code == 429
    assert "Retry-After" in second.headers
    # Auth verifier was NOT called for the rate-limited request.
    assert spy_verifier.call_count == 1

    # 2. CrowdShield per-user write limiter must also apply to inline screenshot contributions.
    client_w, _, _ = _make_configured_app(
        ocr_provider=_FakeOcrProvider(JOB_SCAM_A, succeeded=True),
        screenshot_rate_limit_requests=10,
        screenshot_rate_limit_window_seconds=60,
        crowdshield_write_rate_limit_requests=1,
        crowdshield_write_rate_limit_window_seconds=60,
    )
    ok_res = client_w.post(
        "/api/v1/screenshot-scan",
        files={"file": ("shot1.png", _png_bytes(), "image/png")},
        data={"consent": "true", "community_consent": "true"},
        headers=_auth(TOKEN_A),
    )
    assert ok_res.status_code == 200

    blocked_res = client_w.post(
        "/api/v1/screenshot-scan",
        files={"file": ("shot2.png", _png_bytes(), "image/png")},
        data={"consent": "true", "community_consent": "true"},
        headers=_auth(TOKEN_A),
    )
    assert blocked_res.status_code == 429
    assert "Retry-After" in blocked_res.headers

