from abc import ABC, abstractmethod

from app.schemas.scan import AnalysisMode, ScanRequest, ScanResponse


class ProviderNotConfiguredError(RuntimeError):
    """Raised when a configured analysis provider cannot run (e.g., missing API key)."""


class AnalysisProvider(ABC):
    """
    Contract implemented by every scam analysis backend.

    Phase 2 uses MockRuleAnalysisProvider by default. Future Gemini integration
    implements this exact interface without changing API routes or the frontend.
    """

    mode: AnalysisMode
    name: str

    @abstractmethod
    def analyze(self, request: ScanRequest) -> ScanResponse:
        """Analyze an untrusted message and return a validated ScanResponse."""
