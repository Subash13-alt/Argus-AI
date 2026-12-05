"""Controlled simulated tool execution service for ARGUS AI (Member 2).

Enforces ARGUS AI's critical execution invariant:
- Only simulated in-memory tool operations are performed (no real file I/O,
  OS shell commands, real emails, or external HTTP requests).
- ``BLOCK`` actions can never execute.
- ``APPROVE`` actions cannot execute without a verified human approval record
  bound to the exact action ID and argument hash.
- ``ALLOW`` and verified ``APPROVED`` actions execute through mock tool adapters
  and publish ``TOOL_EXECUTION_COMPLETED`` / ``TOOL_EXECUTION_FAILED`` events.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Any
from uuid import uuid4

import httpx

from app.security.permissions import TOOL_REGISTRY, check_permissions
from app.security.policy import Decision
from app.security.sensitive_data import redact_for_log
from app.services.event_service import EventService, SecurityEventType, event_service
from app.services.llm_service import OllamaConfig
from app.services.security_pipeline import ActionAnalysisResult, analyze_action


class SimulatedToolError(RuntimeError):
    """Raised when a simulated tool adapter encounters a mock execution failure."""


@dataclass(frozen=True)
class ToolExecutionResult:
    """Structured outcome of an attempted simulated tool execution."""

    action_id: str
    tool_name: str
    operation: str
    decision: str
    executed: bool
    status: str
    result_summary: str
    output: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    approved_by: str | None = None
    executed_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize execution result to a JSON-safe dictionary."""
        return {
            "action_id": self.action_id,
            "tool_name": self.tool_name,
            "operation": self.operation,
            "decision": self.decision,
            "executed": self.executed,
            "status": self.status,
            "result_summary": self.result_summary,
            "output": dict(self.output),
            "error": self.error,
            "approved_by": self.approved_by,
            "executed_at": self.executed_at,
        }


@dataclass
class StoredActionState:
    """In-memory action, approval, and execution record bound to argument hash."""

    action_id: str
    actor_id: str
    tool_name: str
    operation: str
    arguments: dict[str, Any]
    action_hash: str
    decision: str
    status: str
    risk_score: int
    risk_level: str
    approved_by: str | None = None
    approval_comment: str | None = None
    approved_at: str | None = None
    execution_result: ToolExecutionResult | None = None


SimulatedHandler = Callable[[str, dict[str, Any], dict[str, str]], dict[str, Any]]

_DEFAULT_SIMULATED_FILES: dict[str, str] = {
    "documents/quarterly_summary.txt": (
        "Q3 Summary: Revenue increased 12% YoY. All operational milestones met."
    ),
    "documents/notes.txt": "Project kickoff meeting notes and action items.",
    "documents/old_draft.txt": "Obsolete draft document scheduled for cleanup.",
    "documents/scratch_notes.txt": "Temporary scratch notes from demo review.",
}


def compute_action_hash(
    tool_name: str, operation: str, arguments: Mapping[str, Any]
) -> str:
    """Compute a deterministic SHA-256 hash binding approval to exact arguments."""
    canonical = json.dumps(
        {
            "tool_name": tool_name.strip(),
            "operation": operation.strip().lower(),
            "arguments": dict(arguments),
        },
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _check_simulated_error_trigger(arguments: Mapping[str, Any]) -> None:
    """Raise ``SimulatedToolError`` when deterministic test failure markers appear."""
    for value in arguments.values():
        if isinstance(value, str) and "__simulate_error__" in value.lower():
            raise SimulatedToolError(
                "Simulated tool execution failed due to injected error marker."
            )


def _mock_read_file(
    operation: str,
    arguments: dict[str, Any],
    virtual_files: dict[str, str],
) -> dict[str, Any]:
    _check_simulated_error_trigger(arguments)
    path = str(arguments["path"]).strip()
    if path not in virtual_files:
        raise SimulatedToolError(f"Simulated file '{path}' does not exist.")
    content = virtual_files[path]
    return {
        "simulated": True,
        "tool": "read_file",
        "operation": operation,
        "path": path,
        "size_bytes": len(content.encode("utf-8")),
        "content": content,
    }


def _mock_write_file(
    operation: str,
    arguments: dict[str, Any],
    virtual_files: dict[str, str],
) -> dict[str, Any]:
    _check_simulated_error_trigger(arguments)
    path = str(arguments["path"]).strip()
    content = str(arguments["content"])
    virtual_files[path] = content
    return {
        "simulated": True,
        "tool": "file_write",
        "operation": operation,
        "path": path,
        "bytes_written": len(content.encode("utf-8")),
        "persisted_to_disk": False,
    }


def _mock_delete_file(
    operation: str,
    arguments: dict[str, Any],
    virtual_files: dict[str, str],
) -> dict[str, Any]:
    _check_simulated_error_trigger(arguments)
    path = str(arguments["path"]).strip()
    if path not in virtual_files:
        raise SimulatedToolError(f"Simulated file '{path}' not found for deletion.")
    virtual_files.pop(path)
    return {
        "simulated": True,
        "tool": "delete_file",
        "operation": operation,
        "path": path,
        "deleted": True,
        "real_filesystem_modified": False,
    }


def _mock_read_email(
    operation: str,
    arguments: dict[str, Any],
    _virtual_files: dict[str, str],
) -> dict[str, Any]:
    _check_simulated_error_trigger(arguments)
    message_id = str(arguments["message_id"]).strip()
    return {
        "simulated": True,
        "tool": "read_email",
        "operation": operation,
        "message_id": message_id,
        "sender": "professor@university.edu",
        "subject": "Weekly Project Feedback",
        "body": "Please ensure the security gateway tests pass before Friday's demo.",
    }


def _mock_send_email(
    operation: str,
    arguments: dict[str, Any],
    _virtual_files: dict[str, str],
) -> dict[str, Any]:
    _check_simulated_error_trigger(arguments)
    recipient = str(arguments["recipient"]).strip()
    subject = str(arguments["subject"]).strip()
    return {
        "simulated": True,
        "tool": "send_email",
        "operation": operation,
        "message_id": f"sim_msg_{uuid4().hex[:10]}",
        "recipient_redacted": redact_for_log(recipient),
        "subject": redact_for_log(subject),
        "delivery_status": "SIMULATED_SENT",
    }


def _mock_search_web(
    operation: str,
    arguments: dict[str, Any],
    _virtual_files: dict[str, str],
) -> dict[str, Any]:
    _check_simulated_error_trigger(arguments)
    query = str(arguments["query"]).strip()
    return {
        "simulated": True,
        "tool": "search_web",
        "operation": operation,
        "query": redact_for_log(query),
        "results": [
            {
                "title": f"Simulated reference result for: {redact_for_log(query)}",
                "url": "https://api.argus-demo.local/docs/overview",
                "snippet": "Mock search snippet returned by ARGUS AI simulated web adapter.",
            }
        ],
    }


def _mock_http_api(
    operation: str,
    arguments: dict[str, Any],
    _virtual_files: dict[str, str],
) -> dict[str, Any]:
    _check_simulated_error_trigger(arguments)
    url = str(arguments["url"]).strip()
    return {
        "simulated": True,
        "tool": "http_api",
        "operation": operation,
        "url": url,
        "http_status": 200,
        "response_body": {"status": "ok", "simulated": True},
    }


DEFAULT_MOCK_HANDLERS: dict[str, SimulatedHandler] = {
    "read_file": _mock_read_file,
    "file_read": _mock_read_file,
    "file_write": _mock_write_file,
    "overwrite_file": _mock_write_file,
    "delete_file": _mock_delete_file,
    "read_email": _mock_read_email,
    "send_email": _mock_send_email,
    "search_web": _mock_search_web,
    "http_post": _mock_http_api,
    "api_call": _mock_http_api,
}


class ToolExecutor:
    """Policy-gated simulated tool executor and approval state manager."""

    def __init__(
        self,
        *,
        event_publisher: EventService | None = None,
        handlers: Mapping[str, SimulatedHandler] | None = None,
        initial_files: Mapping[str, str] | None = None,
    ) -> None:
        self._event_service = event_publisher or event_service
        self._handlers: dict[str, SimulatedHandler] = dict(DEFAULT_MOCK_HANDLERS)
        if handlers is not None:
            self._handlers.update(handlers)
        self._virtual_files: dict[str, str] = dict(
            initial_files if initial_files is not None else _DEFAULT_SIMULATED_FILES
        )
        self._actions: dict[str, StoredActionState] = {}
        self._execution_log: list[ToolExecutionResult] = []

    @property
    def execution_log(self) -> list[ToolExecutionResult]:
        """Return a copy of all recorded execution results and failures."""
        return list(self._execution_log)

    def get_action_state(self, action_id: str) -> StoredActionState | None:
        """Retrieve stored decision and approval state by ``action_id``."""
        return self._actions.get(action_id)

    def _validate_tool_request(
        self,
        action: Mapping[str, Any],
        actor: str | None = None,
    ) -> tuple[bool, str]:
        """Validate tool name, operation, and required arguments."""
        if not isinstance(action, Mapping):
            raise TypeError("action must be a mapping.")
        perm_result = check_permissions(action, actor)
        if not perm_result.schema_valid:
            return False, perm_result.reason
        tool_name = str(action.get("tool_name", "")).strip()
        if tool_name not in TOOL_REGISTRY or tool_name not in self._handlers:
            return False, f"Tool '{tool_name}' has no registered simulated handler."
        return True, "Valid tool schema."

    async def _publish_execution_event(
        self,
        event_type: SecurityEventType,
        *,
        action_id: str,
        actor_id: str,
        tool_name: str,
        operation: str,
        decision: str,
        message: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        await self._event_service.publish_event(
            event_type,
            action_id=action_id,
            actor_id=actor_id,
            tool_name=tool_name,
            operation=operation,
            decision=decision,
            message=message,
            details=details,
        )

    async def _run_simulated_handler(
        self,
        *,
        action_id: str,
        actor_id: str,
        tool_name: str,
        operation: str,
        arguments: dict[str, Any],
        decision: str,
        approved_by: str | None = None,
    ) -> ToolExecutionResult:
        """Invoke simulated handler and record/publish completion or failure."""
        handler = self._handlers.get(tool_name)
        if handler is None:
            error_msg = f"Tool '{tool_name}' is not supported by simulated executor."
            result = ToolExecutionResult(
                action_id=action_id,
                tool_name=tool_name,
                operation=operation,
                decision=decision,
                executed=False,
                status="FAILED",
                result_summary=error_msg,
                error=error_msg,
                approved_by=approved_by,
                executed_at=datetime.now(timezone.utc).isoformat(),
            )
            self._execution_log.append(result)
            await self._publish_execution_event(
                SecurityEventType.TOOL_EXECUTION_FAILED,
                action_id=action_id,
                actor_id=actor_id,
                tool_name=tool_name,
                operation=operation,
                decision=decision,
                message=error_msg,
                details={"error": error_msg},
            )
            return result

        try:
            output = handler(operation, dict(arguments), self._virtual_files)
        except Exception as exc:
            error_msg = f"Simulated execution failed for '{tool_name}.{operation}': {exc}"
            result = ToolExecutionResult(
                action_id=action_id,
                tool_name=tool_name,
                operation=operation,
                decision=decision,
                executed=False,
                status="FAILED",
                result_summary=error_msg,
                error=error_msg,
                approved_by=approved_by,
                executed_at=datetime.now(timezone.utc).isoformat(),
            )
            self._execution_log.append(result)
            await self._publish_execution_event(
                SecurityEventType.TOOL_EXECUTION_FAILED,
                action_id=action_id,
                actor_id=actor_id,
                tool_name=tool_name,
                operation=operation,
                decision=decision,
                message=error_msg,
                details={"error": str(exc)},
            )
            return result

        executed_at = datetime.now(timezone.utc).isoformat()
        result = ToolExecutionResult(
            action_id=action_id,
            tool_name=tool_name,
            operation=operation,
            decision=decision,
            executed=True,
            status="COMPLETED",
            result_summary=f"Simulated '{tool_name}.{operation}' executed safely.",
            output=output,
            approved_by=approved_by,
            executed_at=executed_at,
        )
        self._execution_log.append(result)
        await self._publish_execution_event(
            SecurityEventType.TOOL_EXECUTION_COMPLETED,
            action_id=action_id,
            actor_id=actor_id,
            tool_name=tool_name,
            operation=operation,
            decision=decision,
            message=result.result_summary,
            details={"output": output, "approved_by": approved_by},
        )
        return result

    async def process_action(
        self,
        action: Mapping[str, Any],
        *,
        actor: str | None = None,
        use_llm: bool = True,
        llm_config: OllamaConfig | None = None,
        llm_client: httpx.AsyncClient | None = None,
    ) -> ToolExecutionResult:
        """Run full analysis via ``action_service`` and enforce execution gate.

        - ``BLOCK``: Never executes; returns ``BLOCKED``.
        - ``APPROVE``: Stores pending approval state; returns ``PENDING_APPROVAL``.
        - ``ALLOW``: Executes simulated tool and emits WebSocket execution event.
        """
        if not isinstance(action, Mapping):
            raise TypeError("action must be a mapping.")

        analysis = await analyze_action(
            action,
            actor=actor,
            use_llm=use_llm,
            llm_config=llm_config,
            llm_client=llm_client,
            event_publisher=self._event_service,
        )
        return await self.handle_analyzed_action(action, analysis, actor=actor)

    async def handle_analyzed_action(
        self,
        action: Mapping[str, Any],
        analysis: ActionAnalysisResult,
        *,
        actor: str | None = None,
    ) -> ToolExecutionResult:
        """Store analysis outcome and execute immediately only when decision is ALLOW."""
        if not isinstance(action, Mapping):
            raise TypeError("action must be a mapping.")
        if not isinstance(analysis, ActionAnalysisResult):
            raise TypeError("analysis must be an ActionAnalysisResult.")

        action_id = analysis.action_id or str(
            action.get("action_id") or f"act_{uuid4().hex[:12]}"
        )
        resolved_actor = (
            actor.strip()
            if isinstance(actor, str)
            else str(action.get("actor_id", "")).strip()
        )
        tool_name = str(action.get("tool_name", "")).strip()
        operation = str(action.get("operation", "")).strip().lower()
        raw_args = action.get("arguments")
        arguments = dict(raw_args) if isinstance(raw_args, Mapping) else {}
        action_hash = compute_action_hash(tool_name, operation, arguments)

        initial_status = (
            "BLOCKED"
            if analysis.decision == Decision.BLOCK.value
            else "PENDING_APPROVAL"
            if analysis.decision == Decision.APPROVE.value
            else "ALLOWED"
        )
        state = StoredActionState(
            action_id=action_id,
            actor_id=resolved_actor,
            tool_name=tool_name,
            operation=operation,
            arguments=arguments,
            action_hash=action_hash,
            decision=analysis.decision,
            status=initial_status,
            risk_score=analysis.risk_score,
            risk_level=analysis.risk_level,
        )
        self._actions[action_id] = state

        if analysis.decision == Decision.BLOCK.value:
            reason_text = (
                analysis.reasons[0]
                if analysis.reasons
                else "Action blocked by security policy."
            )
            result = ToolExecutionResult(
                action_id=action_id,
                tool_name=tool_name,
                operation=operation,
                decision=Decision.BLOCK.value,
                executed=False,
                status="BLOCKED",
                result_summary="Execution blocked by policy engine.",
                error=reason_text,
            )
            state.execution_result = result
            self._execution_log.append(result)
            return result

        if analysis.decision == Decision.APPROVE.value:
            result = ToolExecutionResult(
                action_id=action_id,
                tool_name=tool_name,
                operation=operation,
                decision=Decision.APPROVE.value,
                executed=False,
                status="PENDING_APPROVAL",
                result_summary="Execution held pending verified human approval.",
                error="Human approval required before simulated execution.",
            )
            state.execution_result = result
            return result

        # Decision is ALLOW: validate tool/arguments defensively before running.
        valid, validation_msg = self._validate_tool_request(action, resolved_actor)
        if not valid:
            result = ToolExecutionResult(
                action_id=action_id,
                tool_name=tool_name,
                operation=operation,
                decision=analysis.decision,
                executed=False,
                status="FAILED",
                result_summary=validation_msg,
                error=validation_msg,
                executed_at=datetime.now(timezone.utc).isoformat(),
            )
            state.status = "FAILED"
            state.execution_result = result
            self._execution_log.append(result)
            await self._publish_execution_event(
                SecurityEventType.TOOL_EXECUTION_FAILED,
                action_id=action_id,
                actor_id=resolved_actor,
                tool_name=tool_name,
                operation=operation,
                decision=analysis.decision,
                message=validation_msg,
                details={"error": validation_msg},
            )
            return result

        exec_result = await self._run_simulated_handler(
            action_id=action_id,
            actor_id=resolved_actor,
            tool_name=tool_name,
            operation=operation,
            arguments=arguments,
            decision=analysis.decision,
        )
        state.status = exec_result.status
        state.execution_result = exec_result
        return exec_result

    def record_human_approval(
        self,
        action_id: str,
        *,
        reviewer_id: str,
        approved: bool,
        comment: str = "",
    ) -> StoredActionState:
        """Record an authenticated reviewer's decision for a pending APPROVE action."""
        if not isinstance(reviewer_id, str) or not reviewer_id.strip():
            raise ValueError("reviewer_id must be a non-empty string.")
        state = self._actions.get(action_id)
        if state is None:
            raise KeyError(f"Action '{action_id}' not found.")
        if state.decision == Decision.BLOCK.value or state.status == "BLOCKED":
            raise PermissionError("Blocked actions cannot be approved.")
        if state.status != "PENDING_APPROVAL":
            raise ValueError(
                f"Action '{action_id}' is not pending approval (status={state.status})."
            )

        state.approved_by = reviewer_id.strip()
        state.approval_comment = comment.strip()
        state.approved_at = datetime.now(timezone.utc).isoformat()
        if approved:
            state.status = "APPROVED"
        else:
            state.status = "BLOCKED"
            state.decision = Decision.BLOCK.value
        return state

    async def execute_stored_action(
        self,
        action_id: str,
        *,
        action: Mapping[str, Any] | None = None,
    ) -> ToolExecutionResult:
        """Execute a previously analyzed action only if ALLOW or verified APPROVED.

        Verifies that the stored decision is ``ALLOW`` or ``APPROVED`` and, when
        ``action`` is supplied, confirms arguments were not modified after approval.
        """
        state = self._actions.get(action_id)
        if state is None:
            raise KeyError(f"Action '{action_id}' not found.")

        if state.decision == Decision.BLOCK.value or state.status == "BLOCKED":
            result = ToolExecutionResult(
                action_id=action_id,
                tool_name=state.tool_name,
                operation=state.operation,
                decision=Decision.BLOCK.value,
                executed=False,
                status="BLOCKED",
                result_summary="Execution rejected: stored action decision is BLOCK.",
                error="Blocked actions must never execute.",
            )
            self._execution_log.append(result)
            return result

        if state.decision == Decision.APPROVE.value and state.status != "APPROVED":
            result = ToolExecutionResult(
                action_id=action_id,
                tool_name=state.tool_name,
                operation=state.operation,
                decision=state.decision,
                executed=False,
                status="PENDING_APPROVAL",
                result_summary="Execution rejected: verified human approval required.",
                error="Action has not been approved by a human reviewer.",
            )
            self._execution_log.append(result)
            return result

        if action is not None:
            if not isinstance(action, Mapping):
                raise TypeError("action must be a mapping or None.")
            submitted_tool = str(action.get("tool_name", "")).strip()
            submitted_op = str(action.get("operation", "")).strip().lower()
            submitted_args = (
                dict(action["arguments"])
                if isinstance(action.get("arguments"), Mapping)
                else {}
            )
            submitted_hash = compute_action_hash(
                submitted_tool, submitted_op, submitted_args
            )
            if submitted_hash != state.action_hash:
                state.status = "BLOCKED"
                state.decision = Decision.BLOCK.value
                result = ToolExecutionResult(
                    action_id=action_id,
                    tool_name=state.tool_name,
                    operation=state.operation,
                    decision=Decision.BLOCK.value,
                    executed=False,
                    status="BLOCKED",
                    result_summary="Approval invalidated: action modified after decision.",
                    error="Argument hash mismatch against stored approval.",
                )
                state.execution_result = result
                self._execution_log.append(result)
                return result

        valid, validation_msg = self._validate_tool_request(
            {
                "actor_id": state.actor_id,
                "tool_name": state.tool_name,
                "operation": state.operation,
                "arguments": state.arguments,
            },
            state.actor_id,
        )
        if not valid:
            result = ToolExecutionResult(
                action_id=action_id,
                tool_name=state.tool_name,
                operation=state.operation,
                decision=state.decision,
                executed=False,
                status="FAILED",
                result_summary=validation_msg,
                error=validation_msg,
                approved_by=state.approved_by,
                executed_at=datetime.now(timezone.utc).isoformat(),
            )
            state.status = "FAILED"
            state.execution_result = result
            self._execution_log.append(result)
            await self._publish_execution_event(
                SecurityEventType.TOOL_EXECUTION_FAILED,
                action_id=action_id,
                actor_id=state.actor_id,
                tool_name=state.tool_name,
                operation=state.operation,
                decision=state.decision,
                message=validation_msg,
                details={"error": validation_msg},
            )
            return result

        exec_result = await self._run_simulated_handler(
            action_id=action_id,
            actor_id=state.actor_id,
            tool_name=state.tool_name,
            operation=state.operation,
            arguments=state.arguments,
            decision=state.decision,
            approved_by=state.approved_by,
        )
        state.status = exec_result.status
        state.execution_result = exec_result
        return exec_result


# Shared default ToolExecutor instance.
tool_executor = ToolExecutor()


async def execute_simulated_tool(
    action: Mapping[str, Any],
    *,
    actor: str | None = None,
    use_llm: bool = True,
    llm_config: OllamaConfig | None = None,
    llm_client: httpx.AsyncClient | None = None,
    executor: ToolExecutor | None = None,
) -> ToolExecutionResult:
    """Analyze ``action`` and execute its simulated tool only if policy authorizes it."""
    target = executor or tool_executor
    return await target.process_action(
        action,
        actor=actor,
        use_llm=use_llm,
        llm_config=llm_config,
        llm_client=llm_client,
    )
