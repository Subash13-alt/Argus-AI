"""Monitoring alerts and aggregated dashboard statistics service."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.models.action import Action
from app.models.approval_request import ApprovalRequest
from app.models.audit_log import AuditLog
from app.models.security_decision import SecurityDecisionRecord
from app.schemas.monitoring import AlertItem, StatsResponse


def list_alerts(
    db: Session,
    *,
    min_risk_score: float = 0.5,
    decision: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[int, list[AlertItem]]:
    """Retrieve flagged high-risk security decisions."""
    stmt = (
        select(SecurityDecisionRecord)
        .options(joinedload(SecurityDecisionRecord.action))
        .where(SecurityDecisionRecord.risk_score >= min_risk_score)
    )
    count_stmt = select(func.count(SecurityDecisionRecord.id)).where(
        SecurityDecisionRecord.risk_score >= min_risk_score
    )

    if decision:
        normalized = decision.strip().upper()
        stmt = stmt.where(SecurityDecisionRecord.decision == normalized)
        count_stmt = count_stmt.where(SecurityDecisionRecord.decision == normalized)

    total = int(db.scalar(count_stmt) or 0)
    records = list(
        db.scalars(
            stmt.order_by(
                SecurityDecisionRecord.created_at.desc(),
                SecurityDecisionRecord.id.desc(),
            )
            .offset(offset)
            .limit(limit)
        ).all()
    )

    items = [
        AlertItem(
            id=rec.id,
            action_id=rec.action_id,
            request_id=rec.request_id,
            actor_id=rec.action.actor_id if rec.action else "unknown",
            action_type=rec.action.action_type if rec.action else "unknown",
            tool_name=rec.action.tool_name if rec.action else None,
            decision=rec.decision,
            risk_score=rec.risk_score,
            reason=rec.reason,
            findings=rec.findings_json,
            engine_source=rec.engine_source,
            created_at=rec.created_at,
        )
        for rec in records
    ]
    return total, items


def get_system_stats(db: Session) -> StatsResponse:
    """Compute real-time aggregate action, decision, and approval statistics."""
    total_actions = int(db.scalar(select(func.count(Action.id))) or 0)
    executed_actions = int(
        db.scalar(select(func.count(Action.id)).where(Action.is_executed.is_(True))) or 0
    )
    total_audit_logs = int(db.scalar(select(func.count(AuditLog.id))) or 0)

    decision_rows = db.execute(
        select(SecurityDecisionRecord.decision, func.count(SecurityDecisionRecord.id))
        .group_by(SecurityDecisionRecord.decision)
    ).all()
    decision_counts = {str(dec): int(cnt) for dec, cnt in decision_rows}

    approval_rows = db.execute(
        select(ApprovalRequest.status, func.count(ApprovalRequest.id))
        .group_by(ApprovalRequest.status)
    ).all()
    approval_counts = {str(st): int(cnt) for st, cnt in approval_rows}

    event_rows = db.execute(
        select(AuditLog.event_type, func.count(AuditLog.id)).group_by(AuditLog.event_type)
    ).all()
    event_counts = {str(ev): int(cnt) for ev, cnt in event_rows}

    avg_score_raw = db.scalar(select(func.avg(SecurityDecisionRecord.risk_score)))
    average_risk_score = (
        round(float(avg_score_raw), 4) if avg_score_raw is not None else None
    )

    return StatsResponse(
        total_actions=total_actions,
        executed_actions=executed_actions,
        total_audit_logs=total_audit_logs,
        allow_count=decision_counts.get("ALLOW", 0),
        approve_count=decision_counts.get("APPROVE", 0),
        block_count=decision_counts.get("BLOCK", 0),
        pending_approvals=approval_counts.get("PENDING", 0),
        approved_approvals=approval_counts.get("APPROVED", 0),
        rejected_approvals=approval_counts.get("REJECTED", 0),
        average_risk_score=average_risk_score,
        event_counts=event_counts,
    )
