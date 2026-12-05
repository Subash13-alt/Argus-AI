"""Database-backed action analysis, execution, and query service (Member 1)."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.integrations.security_contract import SecurityDecision, SecurityEvaluationInput
from app.integrations.simulated_tools import execute_simulated_tool
from app.models.action import Action
from app.models.security_decision import SecurityDecisionRecord
from app.models.user import User
from app.schemas.action import (
    ActionAnalyzeRequest,
    ActionAnalyzeResponse,
    ActionExecuteRequest,
    ActionExecuteResponse,
    ActionRead,
)
from app.services.approval_service import create_approval_request
from app.services.audit_service import create_audit_log
from app.services.guard_service import run_security_evaluation
from app.services.ws_manager import ws_manager
from app.utils.redaction import redact_sensitive_dict, redact_text


class ActionNotFoundError(KeyError):
    """Raised when a requested action ID does not exist."""


class DuplicateExecutionError(RuntimeError):
    """Raised when attempting to execute an already-executed action."""


class ExecutionBlockedError(PermissionError):
    """Raised when attempting to execute a BLOCKed or REJECTED action."""


class ExecutionPendingApprovalError(PermissionError):
    """Raised when attempting to execute an APPROVE action without human approval."""


def _to_action_read(action: Action) -> ActionRead:
    decision_rec = action.security_decision
    approval_rec = action.approval_request
    return ActionRead(
        id=action.id,
        request_id=action.request_id,
        user_id=action.user_id,
        actor_id=action.actor_id,
        action_type=action.action_type,
        tool_name=action.tool_name,
        content=action.content,
        arguments_json=action.arguments_json,
        context_json=action.context_json,
        is_executed=action.is_executed,
        executed_at=action.executed_at,
        execution_result_json=action.execution_result_json,
        decision=decision_rec.decision if decision_rec else None,
        risk_score=decision_rec.risk_score if decision_rec else None,
        reason=decision_rec.reason if decision_rec else None,
        approval_status=approval_rec.status if approval_rec else None,
        created_at=action.created_at,
    )


def analyze_action(db: Session, payload: ActionAnalyzeRequest) -> ActionAnalyzeResponse:
    """Persist an Action, evaluate it via Security Engine, and log decision & approval."""
    request_id = f"req_{uuid4().hex[:12]}"
    user_id = db.scalar(select(User.id).where(User.external_id == payload.actor_id))

    safe_arguments = redact_sensitive_dict(dict(payload.arguments or {}))
    safe_context = redact_sensitive_dict(dict(payload.context or {}))
    safe_content = redact_text(payload.content)

    action_row = Action(
        request_id=request_id,
        user_id=user_id,
        actor_id=payload.actor_id,
        action_type=payload.action_type,
        tool_name=payload.tool_name,
        content=safe_content,
        arguments_json=safe_arguments,
        context_json=safe_context,
    )
    db.add(action_row)
    db.flush()

    eval_context = dict(payload.context or {})
    if payload.tool_name:
        eval_context.setdefault("tool_name", payload.tool_name)
    if payload.arguments:
        eval_context.setdefault("arguments", dict(payload.arguments))

    eval_input = SecurityEvaluationInput(
        request_id=request_id,
        actor_id=payload.actor_id,
        action=payload.tool_name or payload.action_type,
        content=payload.content,
        context=eval_context,
    )
    result = run_security_evaluation(eval_input)

    decision_row = SecurityDecisionRecord(
        action_id=action_row.id,
        request_id=request_id,
        decision=result.decision.value,
        risk_score=result.risk_score,
        reason=redact_text(result.reason),
        findings_json=result.findings,
        engine_source=result.engine_source,
        metadata_json=redact_sensitive_dict(dict(result.metadata or {})),
    )
    db.add(decision_row)

    audit_entry = create_audit_log(
        db,
        request_id=request_id,
        action_id=action_row.id,
        event_type="action_analyzed",
        actor_id=payload.actor_id,
        action=payload.tool_name or payload.action_type,
        content_preview=safe_content,
        risk_score=result.risk_score,
        decision=result.decision.value,
        reason=result.reason,
        engine_source=result.engine_source,
        metadata={"findings": result.findings, "arguments": safe_arguments},
        commit=False,
    )

    approval_id: int | None = None
    approval_status: str | None = None
    if result.decision == SecurityDecision.APPROVE:
        approval = create_approval_request(
            db,
            audit_log_id=audit_entry.id,
            action_id=action_row.id,
            request_id=request_id,
            requester_id=payload.actor_id,
            action=payload.tool_name or payload.action_type,
            content=safe_content,
            context_json={"arguments": safe_arguments, **safe_context},
            risk_score=result.risk_score,
            reason=result.reason,
            commit=False,
        )
        approval_id = approval.id
        approval_status = approval.status

    db.commit()
    db.refresh(action_row)

    ws_manager.broadcast_sync(
        "action_analyzed",
        {
            "action_id": action_row.id,
            "request_id": request_id,
            "actor_id": action_row.actor_id,
            "tool_name": action_row.tool_name,
            "decision": result.decision.value,
            "risk_score": result.risk_score,
            "approval_id": approval_id,
            "approval_status": approval_status,
        },
    )

    return ActionAnalyzeResponse(
        action_id=action_row.id,
        request_id=request_id,
        actor_id=action_row.actor_id,
        action_type=action_row.action_type,
        tool_name=action_row.tool_name,
        decision=result.decision,
        risk_score=result.risk_score,
        reason=decision_row.reason,
        findings=result.findings,
        engine_source=result.engine_source,
        audit_log_id=audit_entry.id,
        approval_id=approval_id,
        approval_status=approval_status,
        created_at=action_row.created_at,
    )


def execute_action(db: Session, payload: ActionExecuteRequest) -> ActionExecuteResponse:
    """Verify stored decision and approval state before invoking simulated tool."""
    if payload.action_id is None:
        if not payload.actor_id or not payload.content:
            raise ValueError(
                "Either 'action_id' or both 'actor_id' and 'content' must be provided."
            )
        analyzed = analyze_action(
            db,
            ActionAnalyzeRequest(
                actor_id=payload.actor_id,
                action_type=payload.action_type,
                tool_name=payload.tool_name,
                content=payload.content,
                arguments=payload.arguments,
                context=payload.context,
            ),
        )
        target_action_id = analyzed.action_id
    else:
        target_action_id = payload.action_id

    action_row = db.scalar(
        select(Action)
        .options(
            joinedload(Action.security_decision),
            joinedload(Action.approval_request),
        )
        .where(Action.id == target_action_id)
    )
    if action_row is None:
        raise ActionNotFoundError(f"Action {target_action_id} not found.")

    if action_row.is_executed:
        raise DuplicateExecutionError(
            f"Action {action_row.id} has already been executed."
        )

    decision_rec = action_row.security_decision
    if decision_rec is None:
        raise ExecutionBlockedError(
            f"Action {action_row.id} has no recorded security decision."
        )

    approval_rec = action_row.approval_request
    approval_status = approval_rec.status if approval_rec else None

    if decision_rec.decision == SecurityDecision.BLOCK.value:
        raise ExecutionBlockedError(
            f"Action {action_row.id} was BLOCKED by policy: {decision_rec.reason}"
        )

    if decision_rec.decision == SecurityDecision.APPROVE.value:
        if approval_rec is None or approval_rec.status == "PENDING":
            raise ExecutionPendingApprovalError(
                f"Action {action_row.id} requires human approval before execution."
            )
        if approval_rec.status == "REJECTED":
            raise ExecutionBlockedError(
                f"Action {action_row.id} approval request was REJECTED."
            )

    sim_result = execute_simulated_tool(
        tool_name=action_row.tool_name,
        action_type=action_row.action_type,
        arguments=action_row.arguments_json,
        context=action_row.context_json,
    )

    action_row.is_executed = True
    action_row.executed_at = datetime.now(timezone.utc)
    action_row.execution_result_json = sim_result
    db.flush()

    audit_entry = create_audit_log(
        db,
        request_id=action_row.request_id,
        action_id=action_row.id,
        event_type="action_executed",
        actor_id=action_row.actor_id,
        action=action_row.tool_name or action_row.action_type,
        content_preview=action_row.content,
        risk_score=decision_rec.risk_score,
        decision=decision_rec.decision,
        reason="Simulated tool execution completed after policy verification.",
        engine_source=decision_rec.engine_source,
        metadata={"execution_result": sim_result, "approval_status": approval_status},
        commit=False,
    )
    db.commit()

    ws_manager.broadcast_sync(
        "action_executed",
        {
            "action_id": action_row.id,
            "request_id": action_row.request_id,
            "tool_name": action_row.tool_name,
            "decision": decision_rec.decision,
            "executed": True,
        },
    )

    return ActionExecuteResponse(
        action_id=action_row.id,
        request_id=action_row.request_id,
        executed=True,
        decision=decision_rec.decision,
        approval_status=approval_status,
        message="Simulated tool executed successfully.",
        execution_result=sim_result,
        audit_log_id=audit_entry.id,
    )


def get_action_by_id(db: Session, action_id: int) -> ActionRead | None:
    """Fetch a single action with joined decision and approval status."""
    action_row = db.scalar(
        select(Action)
        .options(
            joinedload(Action.security_decision),
            joinedload(Action.approval_request),
        )
        .where(Action.id == action_id)
    )
    if action_row is None:
        return None
    return _to_action_read(action_row)


def list_actions(
    db: Session,
    *,
    actor_id: str | None = None,
    action_type: str | None = None,
    tool_name: str | None = None,
    decision: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[int, list[ActionRead]]:
    """List evaluated actions with optional filters and pagination."""
    stmt = select(Action).options(
        joinedload(Action.security_decision),
        joinedload(Action.approval_request),
    )
    count_stmt = select(func.count(Action.id))
    filters = []

    if actor_id:
        filters.append(Action.actor_id == actor_id.strip())
    if action_type:
        filters.append(Action.action_type == action_type.strip())
    if tool_name:
        filters.append(Action.tool_name == tool_name.strip())
    if decision:
        stmt = stmt.join(Action.security_decision)
        count_stmt = count_stmt.join(Action.security_decision)
        filters.append(SecurityDecisionRecord.decision == decision.strip().upper())

    if filters:
        stmt = stmt.where(*filters)
        count_stmt = count_stmt.where(*filters)

    total = int(db.scalar(count_stmt) or 0)
    rows = list(
        db.scalars(
            stmt.order_by(Action.created_at.desc(), Action.id.desc())
            .offset(offset)
            .limit(limit)
        ).all()
    )
    return total, [_to_action_read(row) for row in rows]
