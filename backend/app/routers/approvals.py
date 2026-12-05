"""Human-in-the-loop approval workflow endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.approval import (
    ApprovalDecisionRequest,
    ApprovalListResponse,
    ApprovalRead,
)
from app.services.approval_service import (
    ApprovalConflictError,
    UnauthorizedApprovalError,
    decide_approval_request,
    get_approval_request,
    list_approval_requests,
)

router = APIRouter(prefix="/api/v1/approvals", tags=["Approvals"])


@router.get("", response_model=ApprovalListResponse)
def list_approvals(
    approval_status: str | None = Query(default=None, alias="status"),
    requester_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> ApprovalListResponse:
    """List approval requests with optional status and requester filters."""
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


@router.get("/{approval_id}", response_model=ApprovalRead)
def get_approval(
    approval_id: int,
    db: Session = Depends(get_db),
) -> ApprovalRead:
    """Get details of a single approval request."""
    approval = get_approval_request(db, approval_id)
    if approval is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request {approval_id} not found.",
        )
    return ApprovalRead.model_validate(approval)


@router.post("/{approval_id}/decision", response_model=ApprovalRead)
def submit_approval_decision(
    approval_id: int,
    payload: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
) -> ApprovalRead:
    """Approve or reject a pending approval request."""
    approval = get_approval_request(db, approval_id)
    if approval is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request {approval_id} not found.",
        )
    try:
        updated = decide_approval_request(
            db,
            approval=approval,
            status=payload.status,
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
