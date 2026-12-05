"""Adapter connecting the ARGUS Backend to the teammate's Security Engine.

Bridges `SecurityEngineProtocol` (`backend/app/integrations/security_contract.py`)
to the deterministic security + optional local LLM pipeline in the repository root's
`security/` and `services/action_service.py` packages without modifying them.
"""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from concurrent.futures import ThreadPoolExecutor
from typing import Any, TypeVar

from app.integrations.security_contract import (
    SecurityDecision,
    SecurityEngineError,
    SecurityEvaluationInput,
    SecurityEvaluationResult,
)

T = TypeVar("T")


def _run_coro(coro: Coroutine[Any, Any, T]) -> T:
    """Execute an async coroutine safely from either sync or async-hosted threads."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def _infer_operation(payload: SecurityEvaluationInput, tool_name: str) -> str:
    """Resolve an operation name for Member 2's permission engine."""
    ctx_op = payload.context.get("operation")
    if isinstance(ctx_op, str) and ctx_op.strip():
        return ctx_op.strip()

    tool_default_ops = {
        "read_email": "read",
        "send_email": "send",
        "file_read": "read",
        "read_file": "read",
        "search_web": "search",
        "file_write": "write",
        "overwrite_file": "overwrite",
        "delete_file": "delete",
        "http_post": "post",
        "api_call": "get",
        "change_permissions": "grant",
    }
    if tool_name in tool_default_ops:
        return tool_default_ops[tool_name]
    if payload.action in {"llm_prompt", "chat", "query"}:
        return "read"
    return payload.action


def _build_action_payload(payload: SecurityEvaluationInput) -> dict[str, Any]:
    """Map SecurityEvaluationInput into Member 2's structured action dict."""
    context = dict(payload.context or {})
    raw_tool = context.get("tool_name")
    tool_name = (
        str(raw_tool).strip()
        if isinstance(raw_tool, str) and raw_tool.strip()
        else (payload.action if payload.action != "llm_prompt" else "search_web")
    )

    raw_args = context.get("arguments")
    arguments: dict[str, Any] = dict(raw_args) if isinstance(raw_args, dict) else {}

    # Provide default query argument for llm_prompt mapped to search_web if none supplied
    if tool_name == "search_web" and "query" not in arguments:
        arguments["query"] = payload.content

    operation = _infer_operation(payload, tool_name)

    action_dict: dict[str, Any] = {
        "action_id": payload.request_id,
        "actor_id": payload.actor_id,
        "tool_name": tool_name,
        "operation": operation,
        "arguments": arguments,
        "user_prompt": payload.content,
    }
    if isinstance(context.get("context_text"), str):
        action_dict["context_text"] = context["context_text"]
    return action_dict


class RealSecurityEngineAdapter:
    """Adapter wrapping `services.action_service.analyze_action` and `security.*`."""

    engine_name: str = "argus-security-engine-v1"

    def __init__(self, *, use_llm: bool | None = None) -> None:
        self._use_llm_override = use_llm

    def evaluate(self, payload: SecurityEvaluationInput) -> SecurityEvaluationResult:
        """Run the teammate's deterministic + optional local LLM security pipeline."""
        try:
            from app.services.llm_service import load_ollama_config
            from app.services.security_pipeline import analyze_action
        except Exception as exc:
            raise SecurityEngineError(
                f"Failed to import ARGUS Security Engine: {exc}",
                code="SECURITY_ENGINE_IMPORT_ERROR",
                retryable=False,
            ) from exc

        action_dict = _build_action_payload(payload)
        llm_config = load_ollama_config()
        use_llm = (
            self._use_llm_override
            if self._use_llm_override is not None
            else llm_config.enabled
        )

        try:
            analysis = _run_coro(
                analyze_action(
                    action_dict,
                    actor=payload.actor_id,
                    use_llm=use_llm,
                    llm_config=llm_config,
                    publish_events=False,
                )
            )
        except Exception as exc:
            raise SecurityEngineError(
                f"Security engine evaluation failed: {exc}",
                code="SECURITY_ENGINE_EXECUTION_ERROR",
                retryable=True,
            ) from exc

        normalized_score = round(min(max(analysis.risk_score / 100.0, 0.0), 1.0), 4)
        findings = [
            {"signal": key, "detected": True}
            for key, active in analysis.signals.items()
            if active
        ]
        reason = "; ".join(analysis.reasons) if analysis.reasons else "No security issues detected."

        return SecurityEvaluationResult(
            decision=SecurityDecision(analysis.decision),
            risk_score=normalized_score,
            reason=reason,
            findings=findings,
            engine_source=self.engine_name,
            metadata={
                "raw_risk_score": analysis.risk_score,
                "risk_level": analysis.risk_level,
                "approval_required": analysis.approval_required,
                "signals": dict(analysis.signals),
                "llm_analysis": (
                    analysis.llm_analysis.model_dump()
                    if analysis.llm_analysis is not None
                    else None
                ),
            },
        )
