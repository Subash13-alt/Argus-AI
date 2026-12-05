"""Phase 3 Actions endpoints (/analyze, /execute, /actions, /actions/{action_id})."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.action import (
    ActionAnalyzeRequest,
    ActionAnalyzeResponse,
    ActionExecuteRequest,
    ActionExecuteResponse,
    ActionListResponse,
    ActionRead,
)
from app.services.action_service import (
    ActionNotFoundError,
    DuplicateExecutionError,
    ExecutionBlockedError,
    ExecutionPendingApprovalError,
    analyze_action,
    execute_action,
    get_action_by_id,
    list_actions,
)
from app.services.guard_service import GuardServiceUnavailableError

router = APIRouter(tags=["Actions"])


@router.post(
    "/analyze",
    response_model=ActionAnalyzeResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze an AI action or prompt",
)
def analyze_action_endpoint(
    payload: ActionAnalyzeRequest,
    db: Session = Depends(get_db),
) -> ActionAnalyzeResponse:
    """Persist an action, evaluate it via the security engine, and record decision & audit log."""
    try:
        return analyze_action(db, payload)
    except GuardServiceUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Security engine unavailable: {exc}",
        ) from exc


@router.post(
    "/execute",
    response_model=ActionExecuteResponse,
    status_code=status.HTTP_200_OK,
    summary="Execute an analyzed or inline AI action",
)
def execute_action_endpoint(
    payload: ActionExecuteRequest,
    db: Session = Depends(get_db),
) -> ActionExecuteResponse:
    """Execute an action if security and approval checks allow it."""
    try:
        return execute_action(db, payload)
    except ActionNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except DuplicateExecutionError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except (ExecutionBlockedError, ExecutionPendingApprovalError) as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except GuardServiceUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Security engine unavailable: {exc}",
        ) from exc


@router.get(
    "/actions",
    response_model=ActionListResponse,
    summary="List evaluated actions with pagination and filters",
)
def list_actions_endpoint(
    actor_id: str | None = Query(default=None),
    action_type: str | None = Query(default=None),
    tool_name: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> ActionListResponse:
    """Retrieve paginated actions from PostgreSQL."""
    total, items = list_actions(
        db,
        actor_id=actor_id,
        action_type=action_type,
        tool_name=tool_name,
        decision=decision,
        limit=limit,
        offset=offset,
    )
    return ActionListResponse(total=total, limit=limit, offset=offset, items=items)


@router.get(
    "/actions/{action_id}",
    response_model=ActionRead,
    summary="Get a single action by ID",
)
def get_action_endpoint(
    action_id: int,
    db: Session = Depends(get_db),
) -> ActionRead:
    """Retrieve a single action record along with its decision and approval status."""
    action_record = get_action_by_id(db, action_id)
    if action_record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Action {action_id} not found.",
        )
    return action_record
