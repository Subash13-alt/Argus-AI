"""Temporary mock security engine adapter for backend development and testing.

NOTE: This is NOT a real security engine and does NOT implement security rules.
It exists solely so the backend API, PostgreSQL audit logging, and approval
workflow can be developed and tested independently until the real security
engine in `app/security/` is ready.
"""

from app.integrations.security_contract import (
    SecurityDecision,
    SecurityEngineError,
    SecurityEvaluationInput,
    SecurityEvaluationResult,
)


class MockSecurityAdapter:
    """Deterministic stub adapter implementing SecurityEngineProtocol."""

    engine_name: str = "mock-security-adapter-v1"

    def evaluate(self, payload: SecurityEvaluationInput) -> SecurityEvaluationResult:
        """Return predictable test decisions based on explicit test markers in content."""
        normalized = payload.content.lower()

        if "[mock_error]" in normalized:
            raise SecurityEngineError(
                "Simulated security engine failure for testing.",
                code="MOCK_ENGINE_FAILURE",
                retryable=True,
            )

        if "[mock_block]" in normalized:
            return SecurityEvaluationResult(
                decision=SecurityDecision.BLOCK,
                risk_score=0.95,
                reason="Mock adapter triggered BLOCK for test marker [mock_block].",
                findings=[{"type": "mock_marker", "marker": "[mock_block]"}],
                engine_source=self.engine_name,
                metadata={"mock": True},
            )

        if "[mock_approve]" in normalized:
            return SecurityEvaluationResult(
                decision=SecurityDecision.APPROVE,
                risk_score=0.60,
                reason="Mock adapter triggered APPROVE for test marker [mock_approve].",
                findings=[{"type": "mock_marker", "marker": "[mock_approve]"}],
                engine_source=self.engine_name,
                metadata={"mock": True},
            )

        return SecurityEvaluationResult(
            decision=SecurityDecision.ALLOW,
            risk_score=0.05,
            reason="Mock adapter default ALLOW (no real security engine connected).",
            findings=[],
            engine_source=self.engine_name,
            metadata={"mock": True},
        )
