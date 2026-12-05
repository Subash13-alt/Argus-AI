"""Audit log query endpoints."""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.audit import AuditLogListResponse, AuditLogRead
from app.services.audit_service import get_audit_log_by_id, list_audit_logs

router = APIRouter(prefix="/api/v1/audit-logs", tags=["Audit Logs"])


@router.get("", response_model=AuditLogListResponse)
def get_audit_logs(
    decision: str | None = Query(default=None),
    actor_id: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    action_id: int | None = Query(default=None, ge=1),
    request_id: str | None = Query(default=None),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> AuditLogListResponse:
    """List audit logs with optional filters."""
    total, items = list_audit_logs(
        db,
        decision=decision,
        actor_id=actor_id,
        event_type=event_type,
        action_id=action_id,
        request_id=request_id,
        start_time=start_time,
        end_time=end_time,
        search=search,
        limit=limit,
        offset=offset,
    )
    return AuditLogListResponse(
        total=total,
        items=[AuditLogRead.model_validate(item) for item in items],
    )


@router.get("/{log_id}", response_model=AuditLogRead)
def get_audit_log(
    log_id: int,
    db: Session = Depends(get_db),
) -> AuditLogRead:
    """Retrieve a single audit log entry by ID."""
    entry = get_audit_log_by_id(db, log_id)
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Audit log {log_id} not found.",
        )
    return AuditLogRead.model_validate(entry)
