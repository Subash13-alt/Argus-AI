"""Schemas for Phase 3 Monitoring endpoints (/logs, /alerts, /stats)."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel


class AlertItem(BaseModel):
    """High-risk or flagged security event derived from security_decisions."""

    id: int
    action_id: int
    request_id: str
    actor_id: str
    action_type: str
    tool_name: str | None = None
    decision: str
    risk_score: float
    reason: str
    findings: list[dict[str, Any]]
    engine_source: str
    created_at: datetime


class AlertListResponse(BaseModel):
    """Paginated list of security alerts."""

    total: int
    limit: int
    offset: int
    items: list[AlertItem]


class StatsResponse(BaseModel):
    """Aggregated system, security decision, and approval statistics."""

    total_actions: int
    executed_actions: int = 0
    total_audit_logs: int
    allow_count: int
    approve_count: int
    block_count: int
    pending_approvals: int
    approved_approvals: int
    rejected_approvals: int
    average_risk_score: float | None = None
    event_counts: dict[str, int] = {}
