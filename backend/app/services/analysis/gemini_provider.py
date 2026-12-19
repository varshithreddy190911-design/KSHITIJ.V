from app.schemas.scan import ScanRequest, ScanResponse
from app.services.analysis.base import AnalysisProvider, ProviderNotConfiguredError


class GeminiAnalysisProvider(AnalysisProvider):
    """
    Placeholder provider reserved for future Google Gemini API integration.

    No external AI calls are made in Phase 2. Selecting ANALYSIS_PROVIDER=gemini
    without wiring the SDK and providing GEMINI_API_KEY raises an explicit error
    rather than pretending mock output came from AI.
    """

    mode = "ai"
    name = "gemini_ai_planned"

    def __init__(self, api_key: str | None, model: str = "gemini-2.5-flash") -> None:
        self._api_key = api_key
        self._model = model

    def analyze(self, request: ScanRequest) -> ScanResponse:
        if not self._api_key or not self._api_key.strip():
            raise ProviderNotConfiguredError(
                "Gemini provider is selected, but GEMINI_API_KEY is not configured. "
                "Set ANALYSIS_PROVIDER=mock to use the offline rule-based scanner."
            )
        raise ProviderNotConfiguredError(
            "Gemini SDK integration is not enabled in Phase 2 Mock Mode. "
            "Use ANALYSIS_PROVIDER=mock until AI integration is activated."
        )
