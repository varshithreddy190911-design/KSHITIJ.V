from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def _make_client(**overrides) -> TestClient:
    settings = Settings(environment="development", **overrides)
    return TestClient(create_app(settings))


def test_root_returns_service_metadata():
    client = _make_client()
    response = client.get("/")
    assert response.status_code == 200
    body = response.json()
    assert body["service"] == "PhishGuard API"
    assert body["tagline"] == "Don't Trust. Verify."
    assert body["health"] == "/api/v1/health"


def test_health_endpoint_returns_ok_and_honest_subsystem_status():
    client = _make_client()
    response = client.get("/api/v1/health")
    assert response.status_code == 200

    body = response.json()
    assert body["status"] == "ok"
    assert body["tagline"] == "Don't Trust. Verify."
    assert body["version"] == "0.5.0"
    assert body["checks"]["api"] == "ok"
    assert body["checks"]["ai_scanner"] == "mock_mode"
    assert body["checks"]["database"] == "ready"
    assert body["checks"]["url_intelligence"] == "heuristic_only"
    assert body["checks"]["screenshot_ocr"] in {"ready", "not_configured"}
    assert "timestamp" in body


def test_security_headers_present_on_api_responses():
    client = _make_client()
    response = client.get("/api/v1/health")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert response.headers["Cache-Control"] == "no-store"
    assert "Permissions-Policy" in response.headers


def test_info_endpoint_lists_roadmap_features():
    client = _make_client()
    response = client.get("/api/v1/info")
    assert response.status_code == 200
    body = response.json()
    assert body["current_phase"] == "Phase 5 — Screenshot Scanner & Local OCR"
    feature_ids = {f["id"]: f["status"] for f in body["features"]}
    assert feature_ids["foundation"] == "implemented"
    assert feature_ids["universal_scanner"] == "mock_mode"
    assert feature_ids["accounts_history"] == "implemented"
    assert feature_ids["url_intelligence"] == "heuristic_only"
    assert feature_ids["screenshot_ocr"] == "implemented"


def test_request_size_limit_rejects_oversized_payload():
    client = _make_client(max_request_size_bytes=64)
    response = client.post(
        "/api/v1/health",
        content="x" * 128,
        headers={"Content-Type": "text/plain"},
    )
    assert response.status_code == 413
    assert response.json()["error"] == "payload_too_large"


def test_production_disables_wildcard_cors():
    try:
        settings = Settings(environment="production", cors_origins="*")
        _ = settings.cors_origin_list
        assert False, "Expected ValueError for wildcard CORS in production"
    except ValueError as exc:
        assert "Wildcard CORS" in str(exc)


def test_production_disables_openapi_docs():
    prod_settings = Settings(environment="production", cors_origins="https://phishguard.example.com")
    prod_client = TestClient(create_app(prod_settings))
    assert prod_client.get("/docs").status_code == 404
    assert prod_client.get("/openapi.json").status_code == 404
    assert prod_client.get("/api/v1/health").status_code == 200
