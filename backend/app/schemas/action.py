"""Request and response schemas for Phase 3 Actions endpoints."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.integrations.security_contract import SecurityDecision


class ActionAnalyzeRequest(BaseModel):
    """Request payload to analyze an AI prompt, tool call, or action."""

    actor_id: str = Field(..., min_length=1, max_length=128, description="User or agent identifier.")
    action_type: str = Field(
        default="llm_prompt",
        min_length=1,
        max_length=128,
        description="Type of action (e.g., llm_prompt, tool_call, data_export).",
    )
    tool_name: str | None = Field(
        default=None,
        max_length=128,
        description="Optional tool name if action_type is a tool invocation.",
    )
    content: str = Field(..., min_length=1, description="Prompt or action content to evaluate.")
    arguments: dict[str, Any] = Field(
        default_factory=dict,
        description="Structured tool/action arguments.",
    )
    context: dict[str, Any] = Field(
        default_factory=dict,
        description="Optional execution context metadata.",
    )


class ActionAnalyzeResponse(BaseModel):
    """Response returned after analyzing an action."""

    action_id: int
    request_id: str
    actor_id: str
    action_type: str
    tool_name: str | None = None
    decision: SecurityDecision
    risk_score: float = Field(..., ge=0.0, le=1.0)
    reason: str
    findings: list[dict[str, Any]] = Field(default_factory=list)
    engine_source: str
    audit_log_id: int
    approval_id: int | None = None
    approval_status: str | None = None
    created_at: datetime


class ActionExecuteRequest(BaseModel):
    """Request payload to execute an action (either by existing action_id or inline)."""

    action_id: int | None = Field(
        default=None,
        ge=1,
        description="Existing analyzed action ID to execute.",
    )
    actor_id: str | None = Field(default=None, min_length=1, max_length=128)
    action_type: str = Field(default="tool_call", min_length=1, max_length=128)
    tool_name: str | None = Field(default=None, max_length=128)
    content: str | None = Field(default=None, min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)


class ActionExecuteResponse(BaseModel):
    """Response returned after attempting to execute an action."""

    action_id: int
    request_id: str
    executed: bool
    decision: str
    approval_status: str | None = None
    message: str
    execution_result: dict[str, Any] = Field(default_factory=dict)
    audit_log_id: int


class ActionRead(BaseModel):
    """Detailed action record with linked security decision and approval status."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    request_id: str
    user_id: int | None = None
    actor_id: str
    action_type: str
    tool_name: str | None = None
    content: str
    arguments_json: dict[str, Any]
    context_json: dict[str, Any]
    is_executed: bool = False
    executed_at: datetime | None = None
    execution_result_json: dict[str, Any] | None = None
    decision: str | None = None
    risk_score: float | None = None
    reason: str | None = None
    approval_status: str | None = None
    created_at: datetime


class ActionListResponse(BaseModel):
    """Paginated list of actions."""

    total: int
    limit: int
    offset: int
    items: list[ActionRead]
