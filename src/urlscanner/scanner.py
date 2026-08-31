import os
from typing import Any, Dict, Optional

from .url_analyzer import AsyncURLAnalyzer


class GeminiURLScanner:
    """Thin facade over AsyncURLAnalyzer for convenient async-context-manager usage."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        analysis_mode: str = "domain",
        redis_client=None,
    ):
        self._analyzer = AsyncURLAnalyzer(
            gemini_api_key=api_key or os.environ["GEMINI_API_KEY"],
            gemini_model=model or os.environ["GEMINI_MODEL"],
            analysis_mode=analysis_mode,
            redis_client=redis_client,
        )

    async def scan(self, url: str) -> Dict[str, Any]:
        """Run the full analysis pipeline and return the assessment dict."""
        return await self._analyzer.get_holistic_url_assessment(url)

    async def get_report(self, assessment: Dict[str, Any]) -> Optional[str]:
        """Return a JSON report string (only populated when verdict is YES/scam)."""
        return await self._analyzer.generate_full_analysis_report_for_attachment(assessment)

    async def close(self) -> None:
        await self._analyzer.close_sessions()

    async def __aenter__(self) -> "GeminiURLScanner":
        return self

    async def __aexit__(self, *args) -> None:
        await self.close()
