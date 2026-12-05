"""AI Risk Guard evaluation endpoints."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.guard import GuardEvaluateRequest, GuardEvaluateResponse
from app.services.guard_service import GuardServiceUnavailableError, evaluate_request

router = APIRouter(prefix="/api/v1/guard", tags=["Guard"])


@router.post("/evaluate", response_model=GuardEvaluateResponse)
def evaluate_guard_request(
    payload: GuardEvaluateRequest,
    db: Session = Depends(get_db),
) -> GuardEvaluateResponse:
    """Evaluate an AI prompt or action through the security engine adapter."""
    try:
        return evaluate_request(db, payload)
    except GuardServiceUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Security engine unavailable: {exc}",
        ) from exc
