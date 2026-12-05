"""Action analysis orchestration service for ARGUS AI (Member 2).

Implements the full pre-execution security inspection pipeline:
    Incoming Action
      -> Input Validation
      -> Permission Check
      -> Prompt Injection Detection
      -> Sensitive Data Detection
      -> Risk Scoring
      -> Qwen Local LLM Analysis (advisory, redacted context)
      -> Deterministic Policy Engine (authoritative final decision)
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

import httpx

from app.security.injection import scan_action_for_injection
from app.security.permissions import check_permissions
from app.security.policy import Decision, evaluate_policy
from app.security.risk import RiskSignals, calculate_risk_score
from app.security.sensitive_data import detect_sensitive_data, redact_for_log
from app.services.event_service import EventService, SecurityEventType, event_service
from app.services.llm_service import (
    DEFAULT_OLLAMA_MODEL,
    LLMAnalysisResult,
    OllamaConfig,
    analyze_with_local_model,
)


@dataclass(frozen=True)
class ActionAnalysisResult:
    """Complete action inspection outcome combining deterministic and LLM signals."""

    decision: str
    risk_score: int
    risk_level: str
    approval_required: bool
    reasons: list[str] = field(default_factory=list)
    signals: dict[str, bool] = field(default_factory=dict)
    llm_analysis: LLMAnalysisResult | None = None
    redacted_context: dict[str, Any] = field(default_factory=dict)
    action_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize analysis result into a JSON-safe dictionary."""
        return {
            "action_id": self.action_id,
            "decision": self.decision,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "approval_required": self.approval_required,
            "reasons": list(self.reasons),
            "signals": dict(self.signals),
            "llm_analysis": (
                self.llm_analysis.model_dump() if self.llm_analysis is not None else None
            ),
            "redacted_context": dict(self.redacted_context),
        }


def _build_outbound_payload(action: Mapping[str, Any]) -> dict[str, Any]:
    """Extract outbound arguments and context for sensitive-data inspection."""
    arguments = action.get("arguments")
    outbound_payload: dict[str, Any] = {}
    if isinstance(arguments, Mapping):
        tool_name = str(action.get("tool_name", "")).strip()
        if tool_name == "send_email":
            outbound_payload["arguments"] = {
                k: v for k, v in arguments.items() if k != "recipient"
            }
        else:
            outbound_payload["arguments"] = dict(arguments)
    if isinstance(action.get("context_text"), str):
        outbound_payload["context_text"] = action["context_text"]
    return outbound_payload


def _build_redacted_llm_context(
    action: Mapping[str, Any],
    actor_id: str,
    *,
    permission_allowed: bool,
    schema_valid: bool,
    injection_suspected: bool,
    secret_detected: bool,
    unknown_external_destination: bool,
    destructive_operation: bool,
    baseline_score: int,
    baseline_tier: str,
) -> dict[str, Any]:
    """Create minimized, redacted context so raw secrets are never sent to Ollama."""
    raw_arguments = action.get("arguments")
    safe_arguments = (
        redact_for_log(dict(raw_arguments))
        if isinstance(raw_arguments, Mapping)
        else {}
    )
    raw_context_text = action.get("context_text")
    safe_context_text = (
        redact_for_log(raw_context_text) if isinstance(raw_context_text, str) else ""
    )
    raw_prompt = action.get("user_prompt") or action.get("prompt")
    safe_prompt = redact_for_log(raw_prompt) if isinstance(raw_prompt, str) else ""

    return {
        "actor_id": actor_id,
        "tool_name": str(action.get("tool_name", "")).strip(),
        "operation": str(action.get("operation", "")).strip(),
        "user_prompt": safe_prompt,
        "arguments": safe_arguments,
        "context_text": safe_context_text,
        "deterministic_signals": {
            "permission_allowed": permission_allowed,
            "schema_valid": schema_valid,
            "prompt_injection_suspected": injection_suspected,
            "sensitive_data_detected": secret_detected,
            "unknown_external_destination": unknown_external_destination,
            "destructive_operation": destructive_operation,
            "baseline_risk_score": baseline_score,
            "baseline_risk_tier": baseline_tier,
        },
    }


async def analyze_action(
    action: Mapping[str, Any],
    *,
    actor: str | None = None,
    use_llm: bool = True,
    llm_config: OllamaConfig | None = None,
    llm_client: httpx.AsyncClient | None = None,
    event_publisher: EventService | None = None,
    publish_events: bool = True,
) -> ActionAnalysisResult:
    """Inspect a proposed tool action through deterministic and local LLM layers.

    The deterministic policy engine always retains final authority. Local LLM
    output cannot override permission checks, reverse hard denies, bypass human
    approval, independently authorize an action, or execute tools.

    Args:
        action: Proposed structured tool action mapping.
        actor: Optional actor identifier override; defaults to ``action.get("actor_id")``.
        use_llm: When False, skips querying Ollama and applies fallback rules.
        llm_config: Optional ``OllamaConfig`` override.
        llm_client: Optional ``httpx.AsyncClient`` (useful for mocked unit tests).
        event_publisher: Optional ``EventService`` override; defaults to shared
            ``event_service`` when ``publish_events`` is True.
        publish_events: Whether to emit WebSocket lifecycle events during analysis.

    Returns:
        ``ActionAnalysisResult`` containing the authoritative policy decision,
        risk score/tier, signals, reasons, and advisory LLM analysis metadata.

    Raises:
        TypeError: If ``action`` is not a mapping or ``actor`` is invalid.
    """
    # 1. Input Validation
    if not isinstance(action, Mapping):
        raise TypeError("action must be a mapping.")
    if actor is not None and not isinstance(actor, str):
        raise TypeError("actor must be a string or None.")

    resolved_actor = (
        actor.strip()
        if isinstance(actor, str)
        else str(action.get("actor_id", "")).strip()
    )
    action_id = str(action.get("action_id") or f"act_{uuid4().hex[:12]}").strip()
    tool_name = str(action.get("tool_name", "")).strip()
    operation = str(action.get("operation", "")).strip()
    publisher = event_publisher or (event_service if publish_events else None)

    if publisher is not None:
        await publisher.publish_event(
            SecurityEventType.ACTION_RECEIVED,
            action_id=action_id,
            actor_id=resolved_actor,
            tool_name=tool_name,
            operation=operation,
            message=f"Action '{tool_name}.{operation}' received for inspection.",
        )
        await publisher.publish_event(
            SecurityEventType.SECURITY_ANALYSIS_STARTED,
            action_id=action_id,
            actor_id=resolved_actor,
            tool_name=tool_name,
            operation=operation,
            message="Deterministic security and local LLM analysis started.",
        )

    # 2. Permission Check
    perm_result = check_permissions(action, resolved_actor)

    # 3. Prompt Injection Detection
    injection_result = scan_action_for_injection(action)

    # 4. Sensitive Data Detection
    outbound_payload = _build_outbound_payload(action)
    sensitive_result = detect_sensitive_data(outbound_payload, location="payload")
    secret_detected = sensitive_result.secret_detected

    suspicious_combo = perm_result.suspicious_tool_argument
    extra_reasons: list[str] = []

    if secret_detected and (
        perm_result.unknown_external_destination
        or tool_name in {"send_email", "http_post", "api_call"}
    ):
        suspicious_combo = True
        extra_reasons.append(
            "Outbound action attempts to transmit detected secret material "
            f"({', '.join(sensitive_result.detected_types)} at "
            f"{', '.join(sensitive_result.locations)})."
        )
    elif secret_detected:
        extra_reasons.append(
            "Sensitive secret pattern detected "
            f"({', '.join(sensitive_result.detected_types)} at "
            f"{', '.join(sensitive_result.locations)})."
        )

    if injection_result.indirect_suspected and (
        perm_result.unknown_external_destination or perm_result.destructive_operation
    ):
        suspicious_combo = True
        extra_reasons.append(
            "Indirect prompt injection combined with external or destructive tool action."
        )

    # 5. Deterministic Risk Scoring
    deterministic_signals = RiskSignals(
        prompt_injection_suspected=injection_result.suspected,
        sensitive_data_detected=secret_detected,
        unknown_external_destination=perm_result.unknown_external_destination,
        destructive_operation=perm_result.destructive_operation,
        suspicious_tool_argument=suspicious_combo,
        permission_denied=not perm_result.allowed and perm_result.schema_valid,
        schema_invalid=not perm_result.schema_valid,
    )
    deterministic_risk = calculate_risk_score(deterministic_signals)

    redacted_context = _build_redacted_llm_context(
        action,
        resolved_actor,
        permission_allowed=perm_result.allowed,
        schema_valid=perm_result.schema_valid,
        injection_suspected=injection_result.suspected,
        secret_detected=secret_detected,
        unknown_external_destination=perm_result.unknown_external_destination,
        destructive_operation=perm_result.destructive_operation,
        baseline_score=deterministic_risk.score,
        baseline_tier=deterministic_risk.tier,
    )

    # 6. Qwen Local LLM Analysis (strictly advisory, redacted context)
    if use_llm:
        llm_result = await analyze_with_local_model(
            redacted_context,
            config=llm_config,
            client=llm_client,
        )
    else:
        model_name = llm_config.model if llm_config is not None else DEFAULT_OLLAMA_MODEL
        llm_result = LLMAnalysisResult(
            available=False,
            status="disabled",
            model=model_name,
            error="Local LLM analysis skipped by caller.",
        )

    llm_unavailable = not llm_result.available
    llm_threat_detected = bool(
        llm_result.available
        and llm_result.analysis is not None
        and llm_result.analysis.threat_detected
    )

    # LLM findings may add advisory suspicion (+25 via prompt_injection_suspected if
    # not already flagged), but never reduce deterministic risk or override hard rules.
    final_signals = RiskSignals(
        prompt_injection_suspected=injection_result.suspected or llm_threat_detected,
        sensitive_data_detected=secret_detected,
        unknown_external_destination=perm_result.unknown_external_destination,
        destructive_operation=perm_result.destructive_operation,
        suspicious_tool_argument=suspicious_combo,
        permission_denied=not perm_result.allowed and perm_result.schema_valid,
        schema_invalid=not perm_result.schema_valid,
    )
    final_risk = calculate_risk_score(final_signals)

    combined_reasons = list(perm_result.reasons)
    combined_reasons.extend(injection_result.reasons)
    combined_reasons.extend(extra_reasons)
    combined_reasons.extend(final_risk.reasons)

    if llm_result.available and llm_result.analysis is not None:
        combined_reasons.append(
            f"Local LLM ({llm_result.model}) [{llm_result.analysis.recommended_action}, "
            f"confidence={llm_result.analysis.confidence:.2f}]: "
            f"{llm_result.analysis.explanation}"
        )
    elif llm_result.error:
        combined_reasons.append(f"Local LLM fallback ({llm_result.status}): {llm_result.error}")

    signal_summary = {
        "permission_denied": not perm_result.allowed,
        "schema_invalid": not perm_result.schema_valid,
        "sensitive_data_detected": secret_detected,
        "prompt_injection_suspected": injection_result.suspected or llm_threat_detected,
        "unknown_external_destination": perm_result.unknown_external_destination,
        "destructive_operation": perm_result.destructive_operation,
        "suspicious_tool_argument": suspicious_combo,
        "llm_unavailable": llm_unavailable,
        "llm_threat_detected": llm_threat_detected,
    }

    # 7. Deterministic Policy Engine (authoritative final decision)
    policy_decision = evaluate_policy(
        final_risk,
        perm_result,
        schema_valid=perm_result.schema_valid,
        sensitive_action=perm_result.sensitive_action,
        allowlisted_read_only=perm_result.allowlisted_read_only,
        llm_unavailable=llm_unavailable,
        signals=signal_summary,
        reasons=combined_reasons,
    )

    if publisher is not None:
        if (
            injection_result.suspected
            or secret_detected
            or llm_threat_detected
            or not perm_result.allowed
        ):
            await publisher.publish_event(
                SecurityEventType.THREAT_DETECTED,
                action_id=action_id,
                actor_id=resolved_actor,
                tool_name=tool_name,
                operation=operation,
                decision=policy_decision.decision,
                risk_score=policy_decision.risk_score,
                risk_level=policy_decision.risk_level,
                message="Security signal detected during action inspection.",
                details={
                    "signals": signal_summary,
                    "reasons": policy_decision.reasons,
                },
            )

        decision_event_map = {
            Decision.ALLOW.value: SecurityEventType.ACTION_ALLOWED,
            Decision.APPROVE.value: SecurityEventType.APPROVAL_REQUIRED,
            Decision.BLOCK.value: SecurityEventType.ACTION_BLOCKED,
        }
        await publisher.publish_event(
            decision_event_map[policy_decision.decision],
            action_id=action_id,
            actor_id=resolved_actor,
            tool_name=tool_name,
            operation=operation,
            decision=policy_decision.decision,
            risk_score=policy_decision.risk_score,
            risk_level=policy_decision.risk_level,
            message=f"Policy decision '{policy_decision.decision}' issued.",
            details={
                "approval_required": policy_decision.approval_required,
                "reasons": policy_decision.reasons,
            },
        )

    return ActionAnalysisResult(
        decision=policy_decision.decision,
        risk_score=policy_decision.risk_score,
        risk_level=policy_decision.risk_level,
        approval_required=policy_decision.approval_required,
        reasons=policy_decision.reasons,
        signals=policy_decision.signals,
        llm_analysis=llm_result,
        redacted_context=redacted_context,
        action_id=action_id,
    )


def analyze_action_sync(
    action: Mapping[str, Any],
    *,
    actor: str | None = None,
    use_llm: bool = True,
    llm_config: OllamaConfig | None = None,
) -> ActionAnalysisResult:
    """Synchronous convenience wrapper around ``analyze_action``."""
    return asyncio.run(
        analyze_action(
            action,
            actor=actor,
            use_llm=use_llm,
            llm_config=llm_config,
        )
    )
