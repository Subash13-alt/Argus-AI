"""Formal integration contract between the ARGUS Backend and Security Engine."""

from enum import Enum
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, Field


class SecurityDecision(str, Enum):
    """Normalized decision values returned by the Security Engine."""

    ALLOW = "ALLOW"
    APPROVE = "APPROVE"
    BLOCK = "BLOCK"


class SecurityEngineError(Exception):
    """Raised when the security engine fails, times out, or returns invalid data."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "SECURITY_ENGINE_ERROR",
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.retryable = retryable


class SecurityEvaluationInput(BaseModel):
    """Standardized input payload sent to the Security Engine."""

    request_id: str = Field(..., min_length=1, description="Unique trace ID for the evaluation.")
    actor_id: str = Field(..., min_length=1, description="User, agent, or service identifier.")
    action: str = Field(..., min_length=1, description="Action type, e.g. llm_prompt or tool_call.")
    content: str = Field(..., description="Content or prompt payload to evaluate.")
    context: dict[str, Any] = Field(default_factory=dict, description="Optional request metadata.")


class SecurityEvaluationResult(BaseModel):
    """Standardized output returned by the Security Engine."""

    decision: SecurityDecision
    risk_score: float = Field(..., ge=0.0, le=1.0, description="Normalized risk score in [0.0, 1.0].")
    reason: str = Field(..., min_length=1, description="Human-readable explanation of the decision.")
    findings: list[dict[str, Any]] = Field(default_factory=list)
    engine_source: str = Field(..., min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)


@runtime_checkable
class SecurityEngineProtocol(Protocol):
    """Protocol that any security engine or adapter must satisfy."""

    engine_name: str

    def evaluate(self, payload: SecurityEvaluationInput) -> SecurityEvaluationResult:
        """Evaluate an AI request and return a normalized SecurityEvaluationResult."""
        ...
