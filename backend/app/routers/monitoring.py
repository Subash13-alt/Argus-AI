"""Phase 3 Monitoring endpoints (/logs, /alerts, /stats)."""

from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.audit import AuditLogListResponse, AuditLogRead
from app.schemas.monitoring import AlertListResponse, StatsResponse
from app.services.audit_service import list_audit_logs
from app.services.monitoring_service import get_system_stats, list_alerts

router = APIRouter(tags=["Monitoring"])


@router.get(
    "/logs",
    response_model=AuditLogListResponse,
    summary="Query audit logs",
)
def get_logs_endpoint(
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
    """Retrieve paginated audit logs from PostgreSQL with filters."""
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


@router.get(
    "/alerts",
    response_model=AlertListResponse,
    summary="List high-risk security alerts",
)
def get_alerts_endpoint(
    min_risk_score: float = Query(default=0.5, ge=0.0, le=1.0),
    decision: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> AlertListResponse:
    """Retrieve flagged or high-risk security decisions."""
    total, items = list_alerts(
        db,
        min_risk_score=min_risk_score,
        decision=decision,
        limit=limit,
        offset=offset,
    )
    return AlertListResponse(total=total, limit=limit, offset=offset, items=items)


@router.get(
    "/stats",
    response_model=StatsResponse,
    summary="Get aggregated security & approval statistics",
)
def get_stats_endpoint(db: Session = Depends(get_db)) -> StatsResponse:
    """Return real-time counts and average risk score computed from PostgreSQL."""
    return get_system_stats(db)
