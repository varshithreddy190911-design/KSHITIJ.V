from abc import ABC, abstractmethod

from PIL import Image

from app.schemas.screenshot import OcrResult


class OcrUnavailableError(RuntimeError):
    """Raised when the local OCR engine binary is not installed or unavailable."""


class OcrTimeoutError(RuntimeError):
    """Raised when OCR processing exceeds the configured execution timeout."""


class OcrBusyError(RuntimeError):
    """Raised when the server has reached its maximum concurrent OCR job limit."""


class OcrProcessingError(RuntimeError):
    """Raised when OCR encounters an unexpected processing failure."""


class OcrProvider(ABC):
    """Modular interface implemented by local OCR providers."""

    name: str

    @abstractmethod
    def extract_text(self, image: Image.Image, *, language: str = "en") -> OcrResult:
        """Extract text from a validated in-memory PIL image."""
