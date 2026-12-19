from app.core.config import Settings
from app.services.analysis.base import AnalysisProvider
from app.services.analysis.gemini_provider import GeminiAnalysisProvider
from app.services.analysis.mock_provider import MockRuleAnalysisProvider


def get_analysis_provider(settings: Settings) -> AnalysisProvider:
    """
    Instantiate the configured analysis provider.

    Defaults to MockRuleAnalysisProvider so PhishGuard works completely offline
    without requiring any API key.
    """
    if settings.analysis_provider == "gemini":
        return GeminiAnalysisProvider(
            api_key=settings.gemini_api_key,
            model=settings.gemini_model,
        )
    return MockRuleAnalysisProvider()
