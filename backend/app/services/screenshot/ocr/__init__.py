"""Modular local OCR provider package."""

from app.services.screenshot.ocr.base import (
    OcrBusyError,
    OcrProcessingError,
    OcrProvider,
    OcrTimeoutError,
    OcrUnavailableError,
)
from app.services.screenshot.ocr.tesseract_provider import (
    TesseractOcrProvider,
    is_tesseract_available,
)

__all__ = [
    "OcrBusyError",
    "OcrProcessingError",
    "OcrProvider",
    "OcrTimeoutError",
    "OcrUnavailableError",
    "TesseractOcrProvider",
    "is_tesseract_available",
]
