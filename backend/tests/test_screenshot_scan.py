import io
import logging
from unittest.mock import patch

from fastapi.testclient import TestClient
from PIL import Image

from app.core.config import Settings
from app.main import create_app
from app.schemas.screenshot import OcrResult
from app.services.screenshot.ocr import (
    OcrBusyError,
    OcrProvider,
    OcrTimeoutError,
    TesseractOcrProvider,
)


def _image_bytes(fmt: str = "PNG", size: tuple[int, int] = (120, 60)) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", size, color=(255, 255, 255))
    img.save(buf, format=fmt)
    return buf.getvalue()


class _FakeOcrProvider(OcrProvider):
    name = "fake_local_ocr"

    def __init__(self, result: OcrResult | None = None, exc: Exception | None = None):
        self._result = result
        self._exc = exc

    def extract_text(self, image: Image.Image, *, language: str = "en") -> OcrResult:
        if self._exc is not None:
            raise self._exc
        assert self._result is not None
        return self._result


def _make_client(ocr_provider: OcrProvider | None = None, **overrides) -> TestClient:
    overrides.setdefault("environment", "development")
    app = create_app(Settings(**overrides))
    if ocr_provider is not None:
        app.state.ocr_provider = ocr_provider
    return TestClient(app)


def test_01_valid_png_jpeg_webp_analyzed_with_phase2_engine():
    fake_ocr = _FakeOcrProvider(
        OcrResult(
            extracted_text=(
                "URGENT: Your SBI KYC expired today. Account will be blocked immediately. "
                "Share your OTP now."
            ),
            character_count=93,
            engine="fake_local_ocr",
            language_requested="en",
            language_used="eng",
            ocr_succeeded=True,
            warnings=[],
        )
    )
    client = _make_client(ocr_provider=fake_ocr)

    for ext, mime, fmt in (
        ("png", "image/png", "PNG"),
        ("jpg", "image/jpeg", "JPEG"),
        ("webp", "image/webp", "WEBP"),
    ):
        res = client.post(
            "/api/v1/screenshot-scan",
            files={"file": (f"shot.{ext}", _image_bytes(fmt), mime)},
            data={"consent": "true", "language": "en"},
        )
        assert res.status_code == 200, f"Failed for {fmt}: {res.text}"
        body = res.json()
        assert body["analysis_source"] == "ocr_extracted_text"
        assert body["external_ai_used"] is False
        assert body["screenshot"]["format"] == fmt
        assert body["ocr"]["ocr_succeeded"] is True
        assert body["analysis"]["risk_level"] == "HIGH"
        assert body["analysis"]["risk_label"] == "High Risk"
        assert body["analysis"]["analysis_mode"] == "mock"
        assert any("OCR-extracted text" in lim for lim in body["analysis"]["limitations"])


def test_02_unsupported_and_dangerous_file_types_rejected():
    client = _make_client(ocr_provider=_FakeOcrProvider(exc=AssertionError("Should not run OCR")))
    bad_files = [
        ("vector.svg", b'<svg xmlns="http://www.w3.org/2000/svg"></svg>', "image/svg+xml"),
        ("anim.gif", b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;", "image/gif"),
        ("doc.pdf", b"%PDF-1.7 fake pdf content", "application/pdf"),
        ("malware.exe", b"MZ\x90\x00\x03\x00\x00\x00", "application/octet-stream"),
        ("page.png", b"<!doctype html><html><script>alert(1)</script></html>", "image/png"),
    ]
    for filename, content, mime in bad_files:
        res = client.post(
            "/api/v1/screenshot-scan",
            files={"file": (filename, content, mime)},
            data={"consent": "true"},
        )
        assert res.status_code == 400, f"Expected 400 for {filename}, got {res.status_code}: {res.text}"


def test_03_spoofed_mime_and_extension_rejected():
    client = _make_client(ocr_provider=_FakeOcrProvider(exc=AssertionError("Should not run OCR")))
    jpeg_data = _image_bytes("JPEG")

    # JPEG bytes claiming to be image/png
    res_mime = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("shot.jpg", jpeg_data, "image/png")},
        data={"consent": "true"},
    )
    assert res_mime.status_code == 400
    assert "MIME" in res_mime.json()["detail"]["message"]

    # JPEG bytes disguised with .png extension
    res_ext = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("shot.png", jpeg_data, "image/jpeg")},
        data={"consent": "true"},
    )
    assert res_ext.status_code == 400


def test_04_oversized_upload_rejected_with_413():
    client = _make_client(
        ocr_provider=_FakeOcrProvider(exc=AssertionError("Should not run OCR")),
        max_screenshot_upload_bytes=2048,
    )
    big_bytes = _image_bytes("PNG", (200, 200)) + (b"\x00" * 3000)
    res = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("huge.png", big_bytes, "image/png")},
        data={"consent": "true"},
    )
    assert res.status_code == 413


def test_05_malformed_image_and_dimension_bomb_rejected():
    client = _make_client(ocr_provider=_FakeOcrProvider(exc=AssertionError("Should not run OCR")))

    # Valid PNG signature followed by garbage
    res_bad = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("broken.png", b"\x89PNG\r\n\x1a\n" + b"corrupt", "image/png")},
        data={"consent": "true"},
    )
    assert res_bad.status_code == 400

    # Exceeds configured max dimension
    small_dim_client = _make_client(
        ocr_provider=_FakeOcrProvider(exc=AssertionError("Should not run OCR")),
        max_screenshot_dimension=100,
    )
    res_dim = small_dim_client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("wide.png", _image_bytes("PNG", (180, 40)), "image/png")},
        data={"consent": "true"},
    )
    assert res_dim.status_code == 400
    assert "dimensions" in res_dim.json()["detail"]["message"].lower()

    # Exceeds configured pixel count cap
    small_px_client = _make_client(
        ocr_provider=_FakeOcrProvider(exc=AssertionError("Should not run OCR")),
        max_screenshot_pixels=10_000,
    )
    res_px = small_px_client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("bomb.png", _image_bytes("PNG", (200, 200)), "image/png")},
        data={"consent": "true"},
    )
    assert res_px.status_code == 400
    assert "pixel" in res_px.json()["detail"]["message"].lower()


def test_06_blank_or_unreadable_ocr_returns_analysis_none():
    empty_ocr = _FakeOcrProvider(
        OcrResult(
            extracted_text="",
            character_count=0,
            engine="fake_local_ocr",
            language_requested="en",
            language_used="eng",
            ocr_succeeded=False,
            warnings=["No readable text was extracted from this image."],
        )
    )
    client = _make_client(ocr_provider=empty_ocr)
    res = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("blank.png", _image_bytes("PNG"), "image/png")},
        data={"consent": "true"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["ocr"]["ocr_succeeded"] is False
    assert body["ocr"]["extracted_text"] == ""
    assert body["analysis"] is None
    assert len(body["ocr"]["warnings"]) >= 1


def test_07_missing_tesseract_binary_returns_503_safely():
    client = _make_client(tesseract_cmd="nonexistent_tesseract_binary_xyz")
    res = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("shot.png", _image_bytes("PNG"), "image/png")},
        data={"consent": "true"},
    )
    assert res.status_code == 503
    assert res.json()["detail"]["error"] == "ocr_unavailable"
    assert "nonexistent_tesseract_binary_xyz" not in res.text


def test_08_ocr_timeout_and_busy_concurrency_handled_safely():
    timeout_client = _make_client(
        ocr_provider=_FakeOcrProvider(exc=OcrTimeoutError("OCR processing timed out."))
    )
    res_timeout = timeout_client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("slow.png", _image_bytes("PNG"), "image/png")},
        data={"consent": "true"},
    )
    assert res_timeout.status_code == 504
    assert res_timeout.json()["detail"]["error"] == "ocr_timeout"

    busy_client = _make_client(
        ocr_provider=_FakeOcrProvider(exc=OcrBusyError("The OCR service is currently busy."))
    )
    res_busy = busy_client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("busy.png", _image_bytes("PNG"), "image/png")},
        data={"consent": "true"},
    )
    assert res_busy.status_code == 503
    assert res_busy.json()["detail"]["error"] == "ocr_busy"
    assert "Retry-After" in res_busy.headers


def test_09_tesseract_language_fallback_warns_when_traineddata_missing():
    provider = TesseractOcrProvider(timeout_seconds=5, max_concurrent_jobs=1)
    img = Image.new("RGB", (60, 40), color=(255, 255, 255))

    with (
        patch("app.services.screenshot.ocr.tesseract_provider.resolve_tesseract_binary", return_value="tesseract"),
        patch("app.services.screenshot.ocr.tesseract_provider.pytesseract.get_languages", return_value=["eng"]),
        patch("app.services.screenshot.ocr.tesseract_provider.pytesseract.image_to_string", return_value="Sample extracted text"),
    ):
        res = provider.extract_text(img, language="hi")

    assert res.ocr_succeeded is True
    assert res.language_requested == "hi"
    assert res.language_used == "eng"
    assert any("hin" in w and "English" in w for w in res.warnings)


def test_10_consent_required_and_external_ai_never_used_without_opt_in():
    fake_ocr = _FakeOcrProvider(
        OcrResult(
            extracted_text="Please share your OTP immediately to avoid account suspension.",
            character_count=62,
            engine="fake_local_ocr",
            language_requested="en",
            language_used="eng",
            ocr_succeeded=True,
            warnings=[],
        )
    )
    # Even if analysis_provider="gemini" is set, missing external_ai_consent MUST stay offline!
    client = _make_client(
        ocr_provider=fake_ocr,
        analysis_provider="gemini",
        gemini_api_key=None,
    )

    res_no_consent = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("shot.png", _image_bytes("PNG"), "image/png")},
        data={"consent": "false"},
    )
    assert res_no_consent.status_code == 422

    res_local_only = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("shot.png", _image_bytes("PNG"), "image/png")},
        data={"consent": "true", "external_ai_consent": "false"},
    )
    assert res_local_only.status_code == 200
    body = res_local_only.json()
    assert body["external_ai_used"] is False
    assert body["analysis"]["analysis_mode"] == "mock"
    assert any("External AI consent was not granted" in lim for lim in body["analysis"]["limitations"])


def test_11_rate_limiting_and_no_private_text_logged(caplog):
    secret_phrase = "SUPER_PRIVATE_BANK_OTP_991122"
    fake_ocr = _FakeOcrProvider(
        OcrResult(
            extracted_text=f"Please verify with {secret_phrase} urgently.",
            character_count=55,
            engine="fake_local_ocr",
            language_requested="en",
            language_used="eng",
            ocr_succeeded=True,
            warnings=[],
        )
    )
    client = _make_client(
        ocr_provider=fake_ocr,
        screenshot_rate_limit_requests=2,
        screenshot_rate_limit_window_seconds=60,
    )
    with caplog.at_level(logging.INFO, logger="phishguard.screenshot"):
        assert client.post(
            "/api/v1/screenshot-scan",
            files={"file": ("private_name.png", _image_bytes("PNG"), "image/png")},
            data={"consent": "true"},
        ).status_code == 200
        assert client.post(
            "/api/v1/screenshot-scan",
            files={"file": ("private_name.png", _image_bytes("PNG"), "image/png")},
            data={"consent": "true"},
        ).status_code == 200
        third = client.post(
            "/api/v1/screenshot-scan",
            files={"file": ("private_name.png", _image_bytes("PNG"), "image/png")},
            data={"consent": "true"},
        )
    assert third.status_code == 429
    assert "Retry-After" in third.headers

    logged = " ".join(r.getMessage() for r in caplog.records)
    assert secret_phrase not in logged
    assert "private_name.png" not in logged


def test_12_screenshot_ocr_detects_all_four_fake_job_tactics():
    sample = (
        "Congratulations! You have been selected for a work-from-home job. "
        "Pay ₹499 registration fees immediately to activate your account. "
        "Limited vacancies available!"
    )
    fake_ocr = _FakeOcrProvider(
        OcrResult(
            extracted_text=sample,
            character_count=len(sample),
            engine="fake_local_ocr",
            language_requested="en",
            language_used="eng",
            ocr_succeeded=True,
            warnings=[],
        )
    )
    client = _make_client(ocr_provider=fake_ocr)
    res = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("job-scam.png", _image_bytes("PNG"), "image/png")},
        data={"consent": "true", "language": "en"},
    )
    assert res.status_code == 200
    analysis = res.json()["analysis"]
    assert analysis["risk_level"] == "HIGH"
    tactics = {t["name"]: t for t in analysis["detected_tactics"]}
    assert set(tactics.keys()) == {
        "Greed & Rewards",
        "Advance Payment Trap",
        "Urgency & Pressure",
        "Scarcity & FOMO",
    }
    assert tactics["Greed & Rewards"]["severity"] == "HIGH"
    assert tactics["Advance Payment Trap"]["severity"] == "HIGH"
    assert any("registration fees" in e.lower() for e in tactics["Advance Payment Trap"]["evidence"])
    assert any("immediately" in e.lower() for e in tactics["Urgency & Pressure"]["evidence"])
    assert any("limited vacancies" in e.lower() for e in tactics["Scarcity & FOMO"]["evidence"])


def test_13_screenshot_ocr_detects_immediate_activation_and_ordered_evidence():
    sample = (
        "Congratulations! You have been selected for a work-from-home job. "
        "Pay ₹499 registration fees for immediate activation. "
        "Limited vacancies available!"
    )
    fake_ocr = _FakeOcrProvider(
        OcrResult(
            extracted_text=sample,
            character_count=len(sample),
            engine="fake_local_ocr",
            language_requested="en",
            language_used="eng",
            ocr_succeeded=True,
            warnings=[],
        )
    )
    client = _make_client(ocr_provider=fake_ocr)
    res = client.post(
        "/api/v1/screenshot-scan",
        files={"file": ("job-scam-immediate.png", _image_bytes("PNG"), "image/png")},
        data={"consent": "true", "language": "en"},
    )
    assert res.status_code == 200
    tactics = {t["name"]: t for t in res.json()["analysis"]["detected_tactics"]}
    assert set(tactics.keys()) == {
        "Greed & Rewards",
        "Advance Payment Trap",
        "Urgency & Pressure",
        "Scarcity & FOMO",
    }
    assert tactics["Urgency & Pressure"]["evidence"] == ["immediate activation"]
    assert tactics["Greed & Rewards"]["evidence"] == [
        "Congratulations! You have been selected",
        "work-from-home job",
    ]
    assert tactics["Advance Payment Trap"]["evidence"] == ["Pay ₹499 registration fees"]


