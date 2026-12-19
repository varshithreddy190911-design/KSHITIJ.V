"""SSRF-safe URL Intelligence service package (zero-fetch design)."""

from app.services.url_intel.service import analyze_url
from app.services.url_intel.validator import UnsafeUrlError

__all__ = ["UnsafeUrlError", "analyze_url"]
