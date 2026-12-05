"""Phase 3 Approvals endpoints (/approvals, /approvals/{action_id}, /approve, /reject)."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.approval import (
    ApprovalActionDecisionRequest,
    ApprovalListResponse,
    ApprovalRead,
)
from app.services.approval_service import (
    ApprovalConflictError,
    UnauthorizedApprovalError,
    decide_approval_request,
    get_approval_by_action_id,
    list_approval_requests,
)

router = APIRouter(prefix="/approvals", tags=["Approvals"])


@router.get(
    "",
    response_model=ApprovalListResponse,
    summary="List approval requests",
)
def list_approvals_endpoint(
    approval_status: str | None = Query(default=None, alias="status"),
    requester_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> ApprovalListResponse:
    """List human-in-the-loop approval requests with optional filtering."""
    total, items = list_approval_requests(
        db,
        status=approval_status,
        requester_id=requester_id,
        limit=limit,
        offset=offset,
    )
    return ApprovalListResponse(
        total=total,
        items=[ApprovalRead.model_validate(item) for item in items],
    )


@router.get(
    "/{action_id}",
    response_model=ApprovalRead,
    summary="Get approval request by action_id",
)
def get_approval_by_action_endpoint(
    action_id: int,
    db: Session = Depends(get_db),
) -> ApprovalRead:
    """Retrieve the approval request associated with a specific action_id."""
    approval = get_approval_by_action_id(db, action_id)
    if approval is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request for action {action_id} not found.",
        )
    return ApprovalRead.model_validate(approval)


@router.post(
    "/{action_id}/approve",
    response_model=ApprovalRead,
    summary="Approve a pending action",
)
def approve_action_endpoint(
    action_id: int,
    payload: ApprovalActionDecisionRequest,
    db: Session = Depends(get_db),
) -> ApprovalRead:
    """Approve a pending approval request for the given action_id."""
    approval = get_approval_by_action_id(db, action_id)
    if approval is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request for action {action_id} not found.",
        )
    try:
        updated = decide_approval_request(
            db,
            approval=approval,
            status="APPROVED",
            reviewer_id=payload.reviewer_id,
            review_notes=payload.review_notes,
        )
    except UnauthorizedApprovalError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except ApprovalConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    return ApprovalRead.model_validate(updated)


@router.post(
    "/{action_id}/reject",
    response_model=ApprovalRead,
    summary="Reject a pending action",
)
def reject_action_endpoint(
    action_id: int,
    payload: ApprovalActionDecisionRequest,
    db: Session = Depends(get_db),
) -> ApprovalRead:
    """Reject a pending approval request for the given action_id."""
    approval = get_approval_by_action_id(db, action_id)
    if approval is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request for action {action_id} not found.",
        )
    try:
        updated = decide_approval_request(
            db,
            approval=approval,
            status="REJECTED",
            reviewer_id=payload.reviewer_id,
            review_notes=payload.review_notes,
        )
    except UnauthorizedApprovalError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except ApprovalConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    return ApprovalRead.model_validate(updated)
