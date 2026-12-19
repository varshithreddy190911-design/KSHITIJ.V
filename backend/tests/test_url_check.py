import logging
from unittest.mock import MagicMock, patch

import httpx
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.services.url_intel.validator import redact_url_for_logging


def _make_client(**overrides) -> TestClient:
    overrides.setdefault("environment", "development")
    overrides.setdefault("url_intel_enabled", False)
    settings = Settings(**overrides)
    return TestClient(create_app(settings))


def test_01_valid_https_url_never_claims_safe():
    client = _make_client()
    with patch("httpx.Client") as mock_http:
        res = client.post(
            "/api/v1/url-check",
            json={"url": "https://example.org/about", "consent": True},
        )
        assert mock_http.call_count == 0
    assert res.status_code == 200
    body = res.json()
    assert body["analysis_mode"] == "heuristic_only"
    assert body["risk_score"] == 0
    assert body["risk_level"] == "LOW"
    assert body["risk_label"] == "Few Indicators Detected"
    assert "does NOT guarantee" in body["summary"]
    assert all(p["status"] == "disabled" for p in body["threat_intelligence"])


def test_02_http_url_flagged_as_unencrypted():
    client = _make_client()
    res = client.post(
        "/api/v1/url-check",
        json={"url": "http://example.org/info", "consent": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["components"]["is_https"] is False
    assert any(i["id"] == "unencrypted_http" for i in body["indicators"])


def test_03_unsafe_schemes_and_malformed_urls_rejected():
    client = _make_client()
    bad_urls = [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "vbscript:msgbox(1)",
        "example.com/no-scheme",
        "http:evil.example.com",
        "https://bank.com\\@evil.example/login",
        "https://example.com/has space",
        "https://:443/missing-host",
    ]
    for bad in bad_urls:
        res = client.post("/api/v1/url-check", json={"url": bad, "consent": True})
        assert res.status_code == 400, f"Expected 400 for {bad!r}, got {res.status_code}"


def test_04_control_characters_and_crlf_rejected():
    client = _make_client()
    for bad in ("https://example.com/\r\nX-Injected: 1", "https://example.com/\x00"):
        res = client.post("/api/v1/url-check", json={"url": bad, "consent": True})
        assert res.status_code == 422


def test_05_ip_literal_and_obfuscated_ipv4_detected():
    client = _make_client()
    res_ipv4 = client.post(
        "/api/v1/url-check",
        json={"url": "http://198.51.100.42/login", "consent": True},
    )
    assert res_ipv4.status_code == 200
    ids = {i["id"] for i in res_ipv4.json()["indicators"]}
    assert "ip_literal_host" in ids
    assert "unencrypted_http" in ids

    for obf_url in ("http://2130706433/admin", "http://0x7f000001/"):
        res_obf = client.post("/api/v1/url-check", json={"url": obf_url, "consent": True})
        assert res_obf.status_code == 200
        obf_body = res_obf.json()
        obf_ids = {i["id"] for i in obf_body["indicators"]}
        assert "obfuscated_ip_host" in obf_ids
        assert "private_or_reserved_target" in obf_ids


def test_06_ssrf_private_and_metadata_targets_never_sent_externally():
    client = _make_client(
        url_intel_enabled=True,
        google_safe_browsing_api_key="test-gsb-key",
        virustotal_api_key="test-vt-key",
    )
    ssrf_urls = [
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://[::1]:8080/",
        "http://[::ffff:127.0.0.1]/secret",
        "http://localhost/status",
    ]
    with patch("httpx.Client") as mock_http:
        for url in ssrf_urls:
            res = client.post(
                "/api/v1/url-check",
                json={"url": url, "consent": True, "external_lookup_consent": True},
            )
            assert res.status_code == 200
            body = res.json()
            assert body["components"]["is_private_or_reserved_ip"] is True
            assert all(p["status"] == "skipped_private_target" for p in body["threat_intelligence"])
            assert body["risk_level"] == "HIGH"
        assert mock_http.call_count == 0


def test_07_embedded_userinfo_spoofing_detected():
    client = _make_client()
    res = client.post(
        "/api/v1/url-check",
        json={"url": "https://sbi.co.in:pass@evil.example/login", "consent": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["components"]["has_userinfo"] is True
    assert any(i["id"] == "embedded_userinfo" for i in body["indicators"])
    assert body["risk_level"] in {"MEDIUM", "HIGH"}


def test_08_punycode_and_mixed_script_homoglyphs_detected():
    client = _make_client()
    res_puny = client.post(
        "/api/v1/url-check",
        json={"url": "https://xn--pypal-4ve.com/signin", "consent": True},
    )
    assert res_puny.status_code == 200
    assert res_puny.json()["components"]["is_punycode"] is True
    assert any(i["id"] == "punycode_host" for i in res_puny.json()["indicators"])

    # Cyrillic 'а' (\u0430) mixed with Latin 'pple.com'
    res_homoglyph = client.post(
        "/api/v1/url-check",
        json={"url": "https://\u0430pple.com/login", "consent": True},
    )
    assert res_homoglyph.status_code == 200
    assert res_homoglyph.json()["components"]["has_non_ascii_host"] is True
    assert any(i["id"] == "non_ascii_host" for i in res_homoglyph.json()["indicators"])


def test_09_misleading_subdomain_high_risk_tld_and_apk_detected():
    client = _make_client()
    res = client.post(
        "/api/v1/url-check",
        json={
            "url": "https://login.verify.sbi.account-check.evil.xyz/update/kyc.apk?redirect=https://other.top",
            "consent": True,
        },
    )
    assert res.status_code == 200
    body = res.json()
    ids = {i["id"] for i in body["indicators"]}
    assert "excessive_subdomains" in ids
    assert "brand_impersonation_pattern" in ids
    assert "high_risk_tld" in ids
    assert "apk_download_path" in ids
    assert "open_redirect_parameter" in ids
    assert body["risk_level"] == "HIGH"
    assert body["risk_label"] == "High Risk"


def test_10_url_shortener_detected_without_following():
    client = _make_client()
    with patch("httpx.Client") as mock_http:
        res = client.post(
            "/api/v1/url-check",
            json={"url": "https://bit.ly/free-reward-123", "consent": True},
        )
        assert mock_http.call_count == 0
    assert res.status_code == 200
    body = res.json()
    assert body["components"]["is_shortener"] is True
    assert any(i["id"] == "url_shortener" for i in body["indicators"])
    assert body["defanged_url"].startswith("hxxps://")


def test_11_consent_and_max_length_enforcement():
    client = _make_client()
    assert client.post(
        "/api/v1/url-check",
        json={"url": "https://example.org", "consent": False},
    ).status_code == 422
    assert client.post(
        "/api/v1/url-check",
        json={"url": "https://example.org"},
    ).status_code == 422

    too_long = "https://example.org/" + ("a" * 2050)
    assert client.post(
        "/api/v1/url-check",
        json={"url": too_long, "consent": True},
    ).status_code == 422


def test_12_external_threat_intel_requires_separate_consent():
    client = _make_client(
        url_intel_enabled=True,
        google_safe_browsing_api_key="secret-gsb-key",
        virustotal_api_key="secret-vt-key",
    )
    with patch("httpx.Client") as mock_http:
        res = client.post(
            "/api/v1/url-check",
            json={
                "url": "https://example.org/check",
                "consent": True,
                "external_lookup_consent": False,
            },
        )
        assert mock_http.call_count == 0

    assert res.status_code == 200
    body = res.json()
    assert body["analysis_mode"] == "heuristic_only"
    assert all(p["status"] == "consent_required" for p in body["threat_intelligence"])


def test_13_external_providers_flagged_clean_and_error_mocked():
    client = _make_client(
        url_intel_enabled=True,
        google_safe_browsing_api_key="super-secret-gsb-key",
        virustotal_api_key="super-secret-vt-key",
    )

    gsb_flagged_resp = MagicMock()
    gsb_flagged_resp.status_code = 200
    gsb_flagged_resp.json.return_value = {
        "matches": [{"threatType": "SOCIAL_ENGINEERING"}]
    }

    vt_timeout = httpx.TimeoutException("timed out")

    mock_client_instance = MagicMock()
    mock_client_instance.__enter__.return_value = mock_client_instance
    mock_client_instance.post.return_value = gsb_flagged_resp
    mock_client_instance.get.side_effect = vt_timeout

    with patch("httpx.Client", return_value=mock_client_instance):
        res = client.post(
            "/api/v1/url-check",
            json={
                "url": "https://phish.example.org/verify",
                "consent": True,
                "external_lookup_consent": True,
            },
        )

    assert res.status_code == 200
    body = res.json()
    assert body["analysis_mode"] == "hybrid"
    assert body["risk_level"] == "HIGH"
    assert body["risk_label"] == "High Risk"
    assert body["risk_score"] >= 85
    # Verify API keys NEVER appear in responses.
    raw_text = res.text
    assert "super-secret-gsb-key" not in raw_text
    assert "super-secret-vt-key" not in raw_text

    by_provider = {p["provider"]: p for p in body["threat_intelligence"]}
    assert by_provider["google_safe_browsing"]["status"] == "flagged"
    assert "SOCIAL_ENGINEERING" in by_provider["google_safe_browsing"]["details"]
    assert by_provider["virustotal"]["status"] == "error"


def test_14_log_redaction_strips_credentials_and_sensitive_query_params(caplog):
    raw = (
        "https://alice:hunter2@example.org/reset"
        "?token=abc123&otp=999888&email=alice@example.org&page=2"
    )
    redacted = redact_url_for_logging(raw)
    assert "hunter2" not in redacted
    assert "abc123" not in redacted
    assert "999888" not in redacted
    assert "alice@example.org" not in redacted
    assert "page=2" in redacted
    assert "[REDACTED]" in redacted

    client = _make_client()
    with caplog.at_level(logging.INFO, logger="phishguard.url_check"):
        res = client.post("/api/v1/url-check", json={"url": raw, "consent": True})
    assert res.status_code == 200
    logged_output = " ".join(r.getMessage() for r in caplog.records)
    assert "hunter2" not in logged_output
    assert "abc123" not in logged_output
    assert "999888" not in logged_output


def test_15_url_check_rate_limiting_returns_429():
    client = _make_client(url_check_rate_limit_requests=2, url_check_rate_limit_window_seconds=60)
    payload = {"url": "https://example.org", "consent": True}
    assert client.post("/api/v1/url-check", json=payload).status_code == 200
    assert client.post("/api/v1/url-check", json=payload).status_code == 200
    third = client.post("/api/v1/url-check", json=payload)
    assert third.status_code == 429
    assert "Retry-After" in third.headers
