"""Append-only audit log service for ARGUS AI Backend."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.models.user import User
from app.utils.redaction import redact_sensitive_dict, redact_text


def _resolve_user_id(db: Session, actor_id: str) -> int | None:
    return db.scalar(select(User.id).where(User.external_id == actor_id))


def create_audit_log(
    db: Session,
    *,
    request_id: str,
    event_type: str,
    actor_id: str,
    action: str,
    content_preview: str,
    risk_score: float | None,
    decision: str,
    reason: str,
    engine_source: str,
    action_id: int | None = None,
    metadata: dict[str, Any] | None = None,
    commit: bool = True,
) -> AuditLog:
    """Create and persist an append-only redacted AuditLog record."""
    safe_preview = redact_text(content_preview)[:500]
    safe_reason = redact_text(reason)
    safe_meta = redact_sensitive_dict(dict(metadata or {}))

    entry = AuditLog(
        request_id=request_id,
        action_id=action_id,
        user_id=_resolve_user_id(db, actor_id),
        event_type=event_type,
        actor_id=actor_id,
        action=action,
        content_preview=safe_preview,
        risk_score=risk_score,
        decision=decision,
        reason=safe_reason,
        engine_source=engine_source,
        metadata_json=safe_meta,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    else:
        db.flush()
    return entry


def get_audit_log_by_id(db: Session, log_id: int) -> AuditLog | None:
    """Fetch a single AuditLog entry by primary key."""
    return db.get(AuditLog, log_id)


def list_audit_logs(
    db: Session,
    *,
    decision: str | None = None,
    actor_id: str | None = None,
    event_type: str | None = None,
    action_id: int | None = None,
    request_id: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[int, list[AuditLog]]:
    """Query paginated audit logs with optional filters."""
    stmt = select(AuditLog)
    count_stmt = select(func.count(AuditLog.id))
    filters = []

    if decision:
        filters.append(AuditLog.decision == decision.strip().upper())
    if actor_id:
        filters.append(AuditLog.actor_id == actor_id.strip())
    if event_type:
        filters.append(AuditLog.event_type == event_type.strip())
    if action_id is not None:
        filters.append(AuditLog.action_id == action_id)
    if request_id:
        filters.append(AuditLog.request_id == request_id.strip())
    if start_time is not None:
        filters.append(AuditLog.created_at >= start_time)
    if end_time is not None:
        filters.append(AuditLog.created_at <= end_time)
    if search:
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                AuditLog.actor_id.ilike(pattern),
                AuditLog.action.ilike(pattern),
                AuditLog.reason.ilike(pattern),
                AuditLog.content_preview.ilike(pattern),
                AuditLog.request_id.ilike(pattern),
            )
        )

    if filters:
        stmt = stmt.where(*filters)
        count_stmt = count_stmt.where(*filters)

    total = int(db.scalar(count_stmt) or 0)
    items = list(
        db.scalars(
            stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .offset(offset)
            .limit(limit)
        ).all()
    )
    return total, items
