"""AI Risk Guard service wrapping SecurityEngineProtocol evaluation."""

from __future__ import annotations

from uuid import uuid4

from sqlalchemy.orm import Session

from app.config import get_settings
from app.integrations.security_adapter import get_security_engine
from app.integrations.security_contract import (
    SecurityDecision,
    SecurityEngineError,
    SecurityEvaluationInput,
    SecurityEvaluationResult,
)
from app.schemas.guard import GuardEvaluateRequest, GuardEvaluateResponse
from app.services.approval_service import create_approval_request
from app.services.audit_service import create_audit_log


class GuardServiceUnavailableError(RuntimeError):
    """Raised when the security engine fails and fail-closed mode is disabled."""


def run_security_evaluation(eval_input: SecurityEvaluationInput) -> SecurityEvaluationResult:
    """Evaluate input via active security engine with fail-closed policy support."""
    settings = get_settings()
    engine = get_security_engine()
    try:
        return engine.evaluate(eval_input)
    except SecurityEngineError as exc:
        if settings.security_engine_fail_closed:
            return SecurityEvaluationResult(
                decision=SecurityDecision.BLOCK,
                risk_score=1.0,
                reason=f"Security engine unavailable (fail-closed): {exc.message}",
                findings=[{"code": exc.code, "fail_closed": True}],
                engine_source=engine.engine_name,
                metadata={"fail_closed": True, "error_code": exc.code},
            )
        raise GuardServiceUnavailableError(exc.message) from exc
    except Exception as exc:
        if settings.security_engine_fail_closed:
            return SecurityEvaluationResult(
                decision=SecurityDecision.BLOCK,
                risk_score=1.0,
                reason=f"Security engine unavailable (fail-closed): {exc}",
                findings=[{"code": "UNEXPECTED_ENGINE_ERROR", "fail_closed": True}],
                engine_source=engine.engine_name,
                metadata={"fail_closed": True},
            )
        raise GuardServiceUnavailableError(str(exc)) from exc


def evaluate_request(db: Session, payload: GuardEvaluateRequest) -> GuardEvaluateResponse:
    """Evaluate a guard request, persist audit/approval state, and return decision."""
    request_id = f"req_{uuid4().hex[:12]}"
    eval_input = SecurityEvaluationInput(
        request_id=request_id,
        actor_id=payload.actor_id,
        action=payload.action,
        content=payload.content,
        context=payload.context,
    )
    result = run_security_evaluation(eval_input)

    audit_entry = create_audit_log(
        db,
        request_id=request_id,
        event_type="guard_evaluated",
        actor_id=payload.actor_id,
        action=payload.action,
        content_preview=payload.content,
        risk_score=result.risk_score,
        decision=result.decision.value,
        reason=result.reason,
        engine_source=result.engine_source,
        metadata={"findings": result.findings, **result.metadata},
        commit=False,
    )

    approval_id: int | None = None
    approval_status: str | None = None
    if result.decision == SecurityDecision.APPROVE:
        approval = create_approval_request(
            db,
            audit_log_id=audit_entry.id,
            action_id=None,
            request_id=request_id,
            requester_id=payload.actor_id,
            action=payload.action,
            content=payload.content,
            context_json=payload.context,
            risk_score=result.risk_score,
            reason=result.reason,
            commit=False,
        )
        approval_id = approval.id
        approval_status = approval.status

    db.commit()

    return GuardEvaluateResponse(
        request_id=request_id,
        decision=result.decision,
        risk_score=result.risk_score,
        reason=result.reason,
        findings=result.findings,
        engine_source=result.engine_source,
        audit_log_id=audit_entry.id,
        approval_id=approval_id,
        approval_status=approval_status,
    )
