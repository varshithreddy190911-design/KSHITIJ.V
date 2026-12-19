import logging
import shutil
import subprocess
import threading

import pytesseract
from PIL import Image, ImageOps

from app.schemas.screenshot import OcrResult
from app.services.screenshot.ocr.base import (
    OcrBusyError,
    OcrProcessingError,
    OcrProvider,
    OcrTimeoutError,
    OcrUnavailableError,
)

logger = logging.getLogger("phishguard.ocr")

LANGUAGE_MAP: dict[str, str] = {
    "en": "eng",
    "eng": "eng",
    "hi": "hin",
    "hin": "hin",
    "te": "tel",
    "tel": "tel",
}


def resolve_tesseract_binary(configured_cmd: str | None = None) -> str | None:
    """Locate a local Tesseract executable without throwing or exposing paths publicly."""
    if configured_cmd and configured_cmd.strip():
        candidate = configured_cmd.strip()
        return candidate if shutil.which(candidate) else None
    return shutil.which("tesseract")


def is_tesseract_available(configured_cmd: str | None = None) -> bool:
    return resolve_tesseract_binary(configured_cmd) is not None


class TesseractOcrProvider(OcrProvider):
    """
    Local-only Tesseract OCR provider.

    Security & reliability controls:
      - Zero external network calls; processes validated images locally on the server.
      - Configurable execution timeout to prevent runaway CPU jobs.
      - Configurable concurrency semaphore (`BoundedSemaphore`) to bound RAM/CPU load.
      - Honest fallback to English (`eng`) with visible warning if requested language
        traineddata (e.g. Hindi or Telugu) is missing.
      - Never logs extracted private text or exposes internal paths in exceptions.
    """

    name = "local_tesseract"

    def __init__(
        self,
        *,
        tesseract_cmd: str | None = None,
        timeout_seconds: int = 10,
        max_concurrent_jobs: int = 2,
    ) -> None:
        self._configured_cmd = tesseract_cmd
        self._timeout_seconds = timeout_seconds
        self._semaphore = threading.BoundedSemaphore(value=max_concurrent_jobs)

    def _prepare_image(self, image: Image.Image) -> Image.Image:
        """Apply light grayscale + autocontrast normalization to aid readability."""
        gray = ImageOps.grayscale(image)
        return ImageOps.autocontrast(gray)

    def _select_language(self, requested_code: str) -> tuple[str, str, list[str]]:
        """Map ISO language hint to installed Tesseract traineddata, falling back to 'eng'."""
        normalized = (requested_code or "en").strip().lower()
        target_tess = LANGUAGE_MAP.get(normalized, "eng")
        warnings: list[str] = []

        if normalized not in LANGUAGE_MAP:
            warnings.append(
                f"Language '{normalized}' is not mapped in Phase 5 OCR; using English ('eng')."
            )

        try:
            installed = set(pytesseract.get_languages(config=""))
        except pytesseract.TesseractNotFoundError as exc:
            raise OcrUnavailableError(
                "Local OCR engine (Tesseract) is not installed on this server."
            ) from exc
        except (pytesseract.TesseractError, OSError, RuntimeError):
            # If language listing fails unexpectedly, fall back conservatively to eng.
            installed = {"eng"}

        if target_tess in installed:
            return normalized, target_tess, warnings

        if "eng" in installed:
            warnings.append(
                f"Requested OCR language data ('{target_tess}') is not installed on the server; "
                "fell back to English ('eng'). Accuracy for non-English text may be limited."
            )
            return normalized, "eng", warnings

        raise OcrUnavailableError(
            "Local OCR language data is not available on this server."
        )

    def extract_text(self, image: Image.Image, *, language: str = "en") -> OcrResult:
        binary = resolve_tesseract_binary(self._configured_cmd)
        if not binary:
            raise OcrUnavailableError(
                "Local OCR engine (Tesseract) is not installed on this server. "
                "Install Tesseract OCR and restart the backend to enable screenshot scanning."
            )

        acquired = self._semaphore.acquire(blocking=False)
        if not acquired:
            raise OcrBusyError(
                "The OCR service is currently busy processing other screenshots. "
                "Please wait a few seconds and try again."
            )

        try:
            # Configure binary path for this execution.
            pytesseract.pytesseract.tesseract_cmd = binary
            lang_requested, lang_used, warnings = self._select_language(language)
            prepared = self._prepare_image(image)

            try:
                raw_text = pytesseract.image_to_string(
                    prepared,
                    lang=lang_used,
                    timeout=self._timeout_seconds,
                )
            except pytesseract.TesseractNotFoundError as exc:
                raise OcrUnavailableError(
                    "Local OCR engine (Tesseract) is not installed on this server."
                ) from exc
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                msg = str(exc).lower()
                if isinstance(exc, subprocess.TimeoutExpired) or "timeout" in msg or "terminated" in msg:
                    logger.warning("OCR timed out after %ss", self._timeout_seconds)
                    raise OcrTimeoutError(
                        "OCR processing timed out. Try uploading a smaller or clearer screenshot."
                    ) from exc
                logger.warning("OCR runtime failure")
                raise OcrProcessingError(
                    "OCR processing failed unexpectedly. Please try another screenshot."
                ) from exc
            except pytesseract.TesseractError as exc:
                err_lower = str(exc).lower()
                if "error opening data file" in err_lower or "failed loading language" in err_lower:
                    raise OcrUnavailableError(
                        "Required OCR language data is missing on the server."
                    ) from exc
                logger.warning("Tesseract error during OCR")
                raise OcrProcessingError(
                    "Could not read text from this image. Try a sharper screenshot."
                ) from exc

            cleaned = raw_text.replace("\x00", "").strip()
            char_count = len(cleaned)
            ocr_succeeded = char_count > 0

            if not ocr_succeeded:
                warnings.append(
                    "No readable text was extracted from this image. It may be blank, blurry, "
                    "low-contrast, or contain stylized text."
                )
            elif char_count < 15:
                warnings.append(
                    "Very little text was extracted. OCR results may be incomplete if the image is blurry or cropped."
                )

            return OcrResult(
                extracted_text=cleaned,
                character_count=char_count,
                engine=self.name,
                language_requested=lang_requested,
                language_used=lang_used,
                ocr_succeeded=ocr_succeeded,
                warnings=warnings,
            )
        finally:
            self._semaphore.release()
