"""Schemas for human-in-the-loop approval workflow."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ApprovalRead(BaseModel):
    """Serialized approval request record."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    audit_log_id: int
    action_id: int | None = None
    request_id: str
    requester_id: str
    action: str
    content: str
    context_json: dict[str, Any]
    risk_score: float
    reason: str
    status: str
    reviewer_id: str | None = None
    review_notes: str | None = None
    created_at: datetime
    reviewed_at: datetime | None = None


class ApprovalDecisionRequest(BaseModel):
    """Reviewer decision payload for approving or rejecting a pending request."""

    status: Literal["APPROVED", "REJECTED"]
    reviewer_id: str = Field(..., min_length=1, max_length=128)
    review_notes: str | None = Field(default=None, max_length=2000)


class ApprovalActionDecisionRequest(BaseModel):
    """Reviewer payload for dedicated /approve and /reject endpoints."""

    reviewer_id: str = Field(..., min_length=1, max_length=128)
    review_notes: str | None = Field(default=None, max_length=2000)


class ApprovalListResponse(BaseModel):
    """Paginated list of approval requests."""

    total: int
    items: list[ApprovalRead]
