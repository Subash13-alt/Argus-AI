"""Schemas for audit log queries."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class AuditLogRead(BaseModel):
    """Serialized audit log entry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    request_id: str
    event_type: str
    actor_id: str
    action: str
    content_preview: str
    risk_score: float | None = None
    decision: str
    reason: str
    engine_source: str
    metadata_json: dict[str, Any]
    created_at: datetime


class AuditLogListResponse(BaseModel):
    """Paginated list of audit log entries."""

    total: int
    items: list[AuditLogRead]
