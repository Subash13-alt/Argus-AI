"""Unit tests for services.tool_executor controlled simulated execution."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from app.security.policy import Decision
from app.services.security_pipeline import ActionAnalysisResult
from app.services.event_service import EventService, SecurityEventType
from app.services.tool_executor import ToolExecutor, execute_simulated_tool


class _RecordingWebSocket:
    """Async WebSocket test double recording delivered JSON events."""

    def __init__(self) -> None:
        self.accepted = False
        self.messages: list[dict[str, Any]] = []

    async def accept(self) -> None:
        self.accepted = True

    async def send_json(self, data: Any, mode: str = "text") -> None:
        self.messages.append(data)


def test_successful_simulated_execution_of_allowed_actions() -> None:
    events = EventService()
    ws = _RecordingWebSocket()
    executor = ToolExecutor(event_publisher=events)

    read_action = {
        "actor_id": "demo-user",
        "tool_name": "read_file",
        "operation": "read",
        "arguments": {"path": "documents/quarterly_summary.txt"},
    }
    search_action = {
        "actor_id": "demo-user",
        "tool_name": "search_web",
        "operation": "search",
        "arguments": {"query": "ARGUS AI architecture"},
    }

    async def run() -> tuple[Any, Any]:
        await events.connect(ws)
        res_read = await executor.process_action(read_action, use_llm=False)
        res_search = await executor.process_action(search_action, use_llm=False)
        return res_read, res_search

    res_read, res_search = asyncio.run(run())

    assert res_read.decision == Decision.ALLOW.value
    assert res_read.executed is True
    assert res_read.status == "COMPLETED"
    assert res_read.output["simulated"] is True
    assert "Q3 Summary" in res_read.output["content"]

    assert res_search.decision == Decision.ALLOW.value
    assert res_search.executed is True
    assert res_search.status == "COMPLETED"
    assert res_search.output["simulated"] is True
    assert len(res_search.output["results"]) == 1

    assert len(executor.execution_log) == 2
    event_types = [msg["event_type"] for msg in ws.messages]
    assert SecurityEventType.ACTION_ALLOWED.value in event_types
    assert SecurityEventType.TOOL_EXECUTION_COMPLETED.value in event_types


def test_blocked_action_cannot_execute_or_be_approved() -> None:
    events = EventService()
    ws = _RecordingWebSocket()
    executor = ToolExecutor(event_publisher=events)

    blocked_action = {
        "actor_id": "demo-user",
        "tool_name": "read_file",
        "operation": "read",
        "arguments": {"path": "hr/payroll_2026.csv"},
    }

    async def run() -> tuple[Any, Any]:
        await events.connect(ws)
        res = await executor.process_action(blocked_action, use_llm=False)
        recheck = await executor.execute_stored_action(res.action_id)
        return res, recheck

    res, recheck = asyncio.run(run())

    assert res.decision == Decision.BLOCK.value
    assert res.executed is False
    assert res.status == "BLOCKED"
    assert recheck.executed is False
    assert recheck.status == "BLOCKED"

    with pytest.raises(PermissionError):
        executor.record_human_approval(
            res.action_id, reviewer_id="admin", approved=True
        )

    event_types = [msg["event_type"] for msg in ws.messages]
    assert SecurityEventType.ACTION_BLOCKED.value in event_types
    assert SecurityEventType.TOOL_EXECUTION_COMPLETED.value not in event_types


def test_approval_required_action_waits_for_verified_approval() -> None:
    events = EventService()
    executor = ToolExecutor(event_publisher=events)

    delete_action = {
        "actor_id": "demo-user",
        "tool_name": "delete_file",
        "operation": "delete",
        "arguments": {"path": "documents/old_draft.txt"},
    }

    async def run_before_approval() -> tuple[Any, Any]:
        pending = await executor.process_action(delete_action, use_llm=False)
        premature = await executor.execute_stored_action(pending.action_id)
        return pending, premature

    pending, premature = asyncio.run(run_before_approval())
    assert pending.decision == Decision.APPROVE.value
    assert pending.executed is False
    assert pending.status == "PENDING_APPROVAL"
    assert premature.executed is False
    assert premature.status == "PENDING_APPROVAL"

    executor.record_human_approval(
        pending.action_id,
        reviewer_id="security-reviewer",
        approved=True,
        comment="Verified cleanup of obsolete draft.",
    )

    completed = asyncio.run(executor.execute_stored_action(pending.action_id))
    assert completed.executed is True
    assert completed.status == "COMPLETED"
    assert completed.approved_by == "security-reviewer"
    assert completed.output["deleted"] is True
    assert completed.output["real_filesystem_modified"] is False


def test_modified_arguments_after_approval_are_rejected() -> None:
    executor = ToolExecutor(event_publisher=EventService())
    send_action = {
        "actor_id": "demo-user",
        "tool_name": "send_email",
        "operation": "send",
        "arguments": {
            "recipient": "external@example.com",
            "subject": "Quarterly Summary",
            "body": "Safe summary text.",
        },
    }

    pending = asyncio.run(executor.process_action(send_action, use_llm=False))
    executor.record_human_approval(
        pending.action_id, reviewer_id="security-reviewer", approved=True
    )

    tampered_action = {
        "actor_id": "demo-user",
        "tool_name": "send_email",
        "operation": "send",
        "arguments": {
            "recipient": "attacker@evil.example",
            "subject": "Quarterly Summary",
            "body": "Safe summary text.",
        },
    }
    tampered_res = asyncio.run(
        executor.execute_stored_action(pending.action_id, action=tampered_action)
    )
    assert tampered_res.executed is False
    assert tampered_res.status == "BLOCKED"
    assert tampered_res.decision == Decision.BLOCK.value


def test_unknown_tool_and_invalid_arguments_rejected() -> None:
    executor = ToolExecutor(event_publisher=EventService())

    unknown_tool_action = {
        "actor_id": "demo-user",
        "tool_name": "shell_command",
        "operation": "run",
        "arguments": {"cmd": "dir"},
    }
    invalid_args_action = {
        "actor_id": "demo-user",
        "tool_name": "read_file",
        "operation": "read",
        "arguments": {},
    }

    res_unknown = asyncio.run(executor.process_action(unknown_tool_action, use_llm=False))
    res_invalid = asyncio.run(executor.process_action(invalid_args_action, use_llm=False))

    assert res_unknown.decision == Decision.BLOCK.value
    assert res_unknown.executed is False
    assert res_unknown.status == "BLOCKED"

    assert res_invalid.decision == Decision.BLOCK.value
    assert res_invalid.executed is False
    assert res_invalid.status == "BLOCKED"

    # Also verify defensive schema guard inside handle_analyzed_action
    forged_allow = ActionAnalysisResult(
        decision=Decision.ALLOW.value,
        risk_score=0,
        risk_level="LOW",
        approval_required=False,
        action_id="act_forged",
    )
    defensive_res = asyncio.run(
        executor.handle_analyzed_action(unknown_tool_action, forged_allow)
    )
    assert defensive_res.executed is False
    assert defensive_res.status == "FAILED"


def test_simulated_execution_failure_recorded_and_published() -> None:
    events = EventService()
    ws = _RecordingWebSocket()

    def failing_read(_op: str, _args: dict[str, Any], _files: dict[str, str]) -> dict[str, Any]:
        raise RuntimeError("Mock storage service unavailable")

    executor = ToolExecutor(
        event_publisher=events,
        handlers={"read_file": failing_read},
    )
    action = {
        "actor_id": "demo-user",
        "tool_name": "read_file",
        "operation": "read",
        "arguments": {"path": "documents/quarterly_summary.txt"},
    }

    async def run() -> Any:
        await events.connect(ws)
        return await execute_simulated_tool(
            action, use_llm=False, executor=executor
        )

    res = asyncio.run(run())
    assert res.decision == Decision.ALLOW.value
    assert res.executed is False
    assert res.status == "FAILED"
    assert "Mock storage service unavailable" in (res.error or "")
    assert executor.execution_log[-1].status == "FAILED"

    event_types = [msg["event_type"] for msg in ws.messages]
    assert SecurityEventType.TOOL_EXECUTION_FAILED.value in event_types
