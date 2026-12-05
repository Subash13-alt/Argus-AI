"""Human-in-the-loop approval workflow service."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.approval_request import ApprovalRequest
from app.models.user import User
from app.services.audit_service import create_audit_log
from app.services.ws_manager import ws_manager
from app.utils.redaction import redact_sensitive_dict, redact_text

AUTHORIZED_REVIEWER_ROLES = frozenset({"ADMIN", "SECURITY_REVIEWER"})


class ApprovalConflictError(RuntimeError):
    """Raised when attempting to decide an already-finalized approval request."""


class UnauthorizedApprovalError(PermissionError):
    """Raised when a reviewer is not authorized or attempts self-approval."""


def create_approval_request(
    db: Session,
    *,
    audit_log_id: int,
    action_id: int | None,
    request_id: str,
    requester_id: str,
    action: str,
    content: str,
    context_json: dict[str, Any],
    risk_score: float,
    reason: str,
    commit: bool = True,
) -> ApprovalRequest:
    """Create a pending ApprovalRequest record."""
    approval = ApprovalRequest(
        audit_log_id=audit_log_id,
        action_id=action_id,
        request_id=request_id,
        requester_id=requester_id,
        action=action,
        content=redact_text(content),
        context_json=redact_sensitive_dict(dict(context_json or {})),
        risk_score=risk_score,
        reason=redact_text(reason),
        status="PENDING",
    )
    db.add(approval)
    if commit:
        db.commit()
        db.refresh(approval)
    else:
        db.flush()
    return approval


def get_approval_request(db: Session, approval_id: int) -> ApprovalRequest | None:
    """Retrieve an ApprovalRequest by primary key."""
    return db.get(ApprovalRequest, approval_id)


def get_approval_by_action_id(db: Session, action_id: int) -> ApprovalRequest | None:
    """Retrieve an ApprovalRequest linked to a given action_id."""
    return db.scalar(select(ApprovalRequest).where(ApprovalRequest.action_id == action_id))


def list_approval_requests(
    db: Session,
    *,
    status: str | None = None,
    requester_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[int, list[ApprovalRequest]]:
    """List approval requests with optional status and requester filters."""
    stmt = select(ApprovalRequest)
    count_stmt = select(func.count(ApprovalRequest.id))
    filters = []

    if status:
        filters.append(ApprovalRequest.status == status.strip().upper())
    if requester_id:
        filters.append(ApprovalRequest.requester_id == requester_id.strip())

    if filters:
        stmt = stmt.where(*filters)
        count_stmt = count_stmt.where(*filters)

    total = int(db.scalar(count_stmt) or 0)
    items = list(
        db.scalars(
            stmt.order_by(ApprovalRequest.created_at.desc(), ApprovalRequest.id.desc())
            .offset(offset)
            .limit(limit)
        ).all()
    )
    return total, items


def decide_approval_request(
    db: Session,
    *,
    approval: ApprovalRequest,
    status: str,
    reviewer_id: str,
    review_notes: str | None = None,
) -> ApprovalRequest:
    """Approve or reject a pending request after verifying reviewer authority."""
    normalized_reviewer = reviewer_id.strip()
    if not normalized_reviewer:
        raise UnauthorizedApprovalError("reviewer_id is required.")

    if normalized_reviewer == approval.requester_id:
        raise UnauthorizedApprovalError("Self-approval is prohibited.")

    reviewer = db.scalar(select(User).where(User.external_id == normalized_reviewer))
    if (
        reviewer is None
        or not reviewer.is_active
        or reviewer.role not in AUTHORIZED_REVIEWER_ROLES
    ):
        raise UnauthorizedApprovalError(
            f"Reviewer '{normalized_reviewer}' is not an active ADMIN or SECURITY_REVIEWER."
        )

    if approval.status != "PENDING":
        raise ApprovalConflictError(
            f"Approval request {approval.id} is already finalized with status '{approval.status}'."
        )

    target_status = status.strip().upper()
    if target_status not in {"APPROVED", "REJECTED"}:
        raise ValueError(f"Invalid approval decision status '{status}'.")

    approval.status = target_status
    approval.reviewer_id = normalized_reviewer
    approval.reviewer_user_id = reviewer.id
    approval.review_notes = review_notes.strip() if isinstance(review_notes, str) else None
    approval.reviewed_at = datetime.now(timezone.utc)
    db.flush()

    decision_label = "ALLOW" if target_status == "APPROVED" else "BLOCK"
    create_audit_log(
        db,
        request_id=approval.request_id,
        action_id=approval.action_id,
        event_type="approval_decided",
        actor_id=normalized_reviewer,
        action=approval.action,
        content_preview=approval.content,
        risk_score=approval.risk_score,
        decision=decision_label,
        reason=(
            f"Approval {target_status.lower()} by {normalized_reviewer}"
            + (f": {approval.review_notes}" if approval.review_notes else "")
        ),
        engine_source="human-approval-workflow",
        metadata={"approval_id": approval.id, "approval_status": target_status},
        commit=False,
    )
    db.commit()
    db.refresh(approval)

    ws_manager.broadcast_sync(
        "approval_decided",
        {
            "approval_id": approval.id,
            "action_id": approval.action_id,
            "request_id": approval.request_id,
            "status": approval.status,
            "reviewer_id": approval.reviewer_id,
        },
    )
    return approval
