import io
import os
import warnings
from dataclasses import dataclass
from typing import Literal

from PIL import Image, UnidentifiedImageError

from app.schemas.screenshot import ScreenshotMetadata

AllowedFormat = Literal["PNG", "JPEG", "WEBP"]
AllowedMime = Literal["image/png", "image/jpeg", "image/webp"]

FORMAT_TO_MIME: dict[AllowedFormat, AllowedMime] = {
    "PNG": "image/png",
    "JPEG": "image/jpeg",
    "WEBP": "image/webp",
}

ALLOWED_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp"})
EXTENSION_TO_FORMAT: dict[str, AllowedFormat] = {
    ".png": "PNG",
    ".jpg": "JPEG",
    ".jpeg": "JPEG",
    ".webp": "WEBP",
}
MIME_TO_FORMAT: dict[str, AllowedFormat] = {
    "image/png": "PNG",
    "image/jpeg": "JPEG",
    "image/jpg": "JPEG",  # Occasional non-standard client header; still magic-byte verified
    "image/webp": "WEBP",
}

# Explicit blocklist of dangerous/unsupported signatures for clear error messages.
_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_JPEG_SIG = b"\xff\xd8\xff"


class InvalidScreenshotError(ValueError):
    """Raised when an uploaded file fails image security or integrity validation."""


class ScreenshotTooLargeError(InvalidScreenshotError):
    """Raised when an uploaded screenshot exceeds the configured byte cap."""


@dataclass(frozen=True)
class ValidatedScreenshot:
    """Clean, EXIF-stripped in-memory PIL image paired with verified metadata."""

    image: Image.Image
    metadata: ScreenshotMetadata


def _detect_magic_format(data: bytes) -> AllowedFormat | None:
    """Inspect leading raw magic bytes without trusting filename or MIME headers."""
    if data.startswith(_PNG_SIG):
        return "PNG"
    if data.startswith(_JPEG_SIG):
        return "JPEG"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    return None


def _reject_known_disallowed_magic(data: bytes) -> None:
    head = data[:512].lstrip()
    lower_head = head.lower()
    if data.startswith((b"GIF87a", b"GIF89a")):
        raise InvalidScreenshotError("GIF images are not supported. Upload PNG, JPG, JPEG, or WebP.")
    if data.startswith(b"%PDF-"):
        raise InvalidScreenshotError("PDF documents are not supported. Upload a PNG, JPG, JPEG, or WebP screenshot.")
    if data.startswith(b"MZ") or data.startswith(b"\x7fELF"):
        raise InvalidScreenshotError("Executable or binary files are not allowed.")
    if lower_head.startswith((b"<svg", b"<?xml", b"<!doctype html", b"<html", b"<script")):
        raise InvalidScreenshotError("SVG, XML, and HTML files are not allowed for security reasons.")


def validate_screenshot_bytes(
    data: bytes,
    *,
    filename: str | None,
    declared_content_type: str | None,
    max_bytes: int,
    max_dimension: int,
    max_pixels: int,
) -> ValidatedScreenshot:
    """
    Validate an uploaded screenshot strictly in memory:
      1. Non-empty & within max byte limit.
      2. Disallowed extensions / MIME types rejected early.
      3. Magic bytes verified to match PNG, JPEG, or WebP.
      4. Declared MIME type and extension must agree with actual magic format.
      5. Decompression-bomb guard via Pillow MAX_IMAGE_PIXELS + explicit width/height cap.
      6. Structural verification (`verify()`), single-frame check, and EXIF-stripping re-create.
    """
    if not data:
        raise InvalidScreenshotError("The uploaded file is empty.")

    if len(data) > max_bytes:
        limit_mb = max_bytes / (1024 * 1024)
        raise ScreenshotTooLargeError(
            f"Uploaded image exceeds the maximum allowed size of {limit_mb:.1f} MB."
        )

    # Check extension if supplied (never trust it alone, but block obvious bad extensions).
    ext_format: AllowedFormat | None = None
    if filename:
        _, ext = os.path.splitext(filename.strip().lower())
        if ext and ext not in ALLOWED_EXTENSIONS:
            raise InvalidScreenshotError(
                f"Unsupported file extension '{ext}'. Only PNG, JPG, JPEG, and WebP images are allowed."
            )
        ext_format = EXTENSION_TO_FORMAT.get(ext)

    # Check declared Content-Type header if supplied.
    declared_mime = (declared_content_type or "").split(";", 1)[0].strip().lower()
    mime_format: AllowedFormat | None = None
    if declared_mime and declared_mime != "application/octet-stream":
        if declared_mime not in MIME_TO_FORMAT:
            raise InvalidScreenshotError(
                f"Unsupported file type '{declared_mime}'. Only PNG, JPG, JPEG, and WebP images are allowed."
            )
        mime_format = MIME_TO_FORMAT[declared_mime]

    # Inspect actual file signature (magic bytes).
    _reject_known_disallowed_magic(data)
    magic_format = _detect_magic_format(data)
    if magic_format is None:
        raise InvalidScreenshotError(
            "File content is not a valid PNG, JPEG, or WebP image."
        )

    # Detect spoofed MIME header or mismatched extension.
    if mime_format is not None and mime_format != magic_format:
        raise InvalidScreenshotError(
            "Declared MIME type does not match the actual image content."
        )
    if ext_format is not None and ext_format != magic_format:
        raise InvalidScreenshotError(
            "File extension does not match the actual image content."
        )

    # Guard against decompression bombs & verify integrity in memory.
    previous_max_pixels = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = max_pixels
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            try:
                with Image.open(io.BytesIO(data)) as verify_img:
                    if verify_img.format != magic_format:
                        raise InvalidScreenshotError(
                            "Image header format does not match the detected file signature."
                        )
                    width, height = verify_img.size
                    if width <= 0 or height <= 0:
                        raise InvalidScreenshotError("Image has invalid dimensions.")
                    if width > max_dimension or height > max_dimension:
                        raise InvalidScreenshotError(
                            f"Image dimensions ({width}x{height}) exceed the maximum allowed "
                            f"{max_dimension}x{max_dimension} pixels."
                        )
                    if width * height > max_pixels:
                        raise InvalidScreenshotError(
                            f"Image pixel count exceeds the maximum allowed {max_pixels:,} pixels."
                        )
                    verify_img.verify()

                with Image.open(io.BytesIO(data)) as decode_img:
                    # Reject animated/multi-frame images (e.g. animated WebP)
                    if getattr(decode_img, "is_animated", False) or getattr(decode_img, "n_frames", 1) > 1:
                        raise InvalidScreenshotError(
                            "Animated or multi-frame images are not supported. Upload a single static screenshot."
                        )
                    decode_img.load()
                    # Convert to clean RGB image to strip EXIF/GPS/embedded metadata before OCR.
                    clean_img = decode_img.convert("RGB")
            except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
                raise InvalidScreenshotError(
                    "Image rejected: potential decompression bomb or excessive pixel count."
                ) from exc
            except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
                if isinstance(exc, InvalidScreenshotError):
                    raise
                raise InvalidScreenshotError(
                    "The uploaded image is corrupted or cannot be decoded safely."
                ) from exc
    finally:
        Image.MAX_IMAGE_PIXELS = previous_max_pixels

    metadata = ScreenshotMetadata(
        format=magic_format,
        mime_type=FORMAT_TO_MIME[magic_format],
        width=clean_img.width,
        height=clean_img.height,
        size_bytes=len(data),
    )
    return ValidatedScreenshot(image=clean_img, metadata=metadata)
