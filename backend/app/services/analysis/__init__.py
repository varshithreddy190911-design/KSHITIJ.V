"""Pluggable scam analysis provider package."""

from app.services.analysis.base import AnalysisProvider, ProviderNotConfiguredError
from app.services.analysis.factory import get_analysis_provider

__all__ = [
    "AnalysisProvider",
    "ProviderNotConfiguredError",
    "get_analysis_provider",
]
