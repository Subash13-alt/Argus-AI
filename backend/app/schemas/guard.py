"""Schemas for AI risk evaluation endpoint."""

from typing import Any

from pydantic import BaseModel, Field

from app.integrations.security_contract import SecurityDecision


class GuardEvaluateRequest(BaseModel):
    """Incoming request to evaluate an AI prompt, tool call, or action."""

    actor_id: str = Field(..., min_length=1, max_length=128)
    action: str = Field(default="llm_prompt", min_length=1, max_length=128)
    content: str = Field(..., min_length=1)
    context: dict[str, Any] = Field(default_factory=dict)


class GuardEvaluateResponse(BaseModel):
    """Result of evaluating an AI request through the security engine."""

    request_id: str
    decision: SecurityDecision
    risk_score: float = Field(..., ge=0.0, le=1.0)
    reason: str
    findings: list[dict[str, Any]] = Field(default_factory=list)
    engine_source: str
    audit_log_id: int
    approval_id: int | None = None
    approval_status: str | None = None
