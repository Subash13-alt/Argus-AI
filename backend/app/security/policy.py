"""Authoritative policy enforcement engine for ARGUS AI.

Maps permission checks, schema validation, deterministic security findings,
and heuristic risk scores to one of three decisions: ``ALLOW``, ``APPROVE``,
or ``BLOCK``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from app.security.injection import scan_action_for_injection
from app.security.permissions import PermissionResult, check_permissions
from app.security.risk import RiskAssessment, RiskSignals, calculate_risk_score, determine_risk_tier
from app.security.sensitive_data import detect_sensitive_data


class Decision(str, Enum):
    """Authoritative pre-execution gateway decisions."""

    ALLOW = "ALLOW"
    APPROVE = "APPROVE"
    BLOCK = "BLOCK"


HIGH_RISK_BLOCK_THRESHOLD = 71
MEDIUM_RISK_APPROVE_THRESHOLD = 31


@dataclass(frozen=True)
class PolicyDecision:
    """Structured policy enforcement decision for a proposed tool action."""

    decision: str
    risk_score: int
    risk_level: str
    approval_required: bool
    reasons: list[str] = field(default_factory=list)
    signals: dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy decision matching the ARGUS AI API contract."""
        return {
            "decision": self.decision,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "approval_required": self.approval_required,
            "reasons": list(self.reasons),
            "signals": dict(self.signals),
        }


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    """Return unique non-empty strings preserving first-seen order."""
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def evaluate_policy(
    score: int | RiskAssessment,
    permission_allowed: bool | PermissionResult,
    schema_valid: bool = True,
    sensitive_action: bool = False,
    *,
    allowlisted_read_only: bool = True,
    llm_unavailable: bool = False,
    signals: Mapping[str, bool] | None = None,
    reasons: list[str] | None = None,
) -> PolicyDecision:
    """Evaluate final ``ALLOW``, ``APPROVE``, or ``BLOCK`` policy decision.

    Follows Section 10.3 of the ARGUS AI report:
    1. Invalid/unknown schema -> ``BLOCK``.
    2. Permission denied (hard deny) -> ``BLOCK`` (score cannot override).
    3. ``score >= 71`` (HIGH) -> ``BLOCK``.
    4. ``score >= 31`` (MEDIUM) or ``sensitive_action`` -> ``APPROVE``.
    5. When ``llm_unavailable`` is True, hold non-read-only actions as ``APPROVE``.
    6. Otherwise -> ``ALLOW``.

    Args:
        score: Integer 0-100 score or ``RiskAssessment`` object.
        permission_allowed: Boolean permission flag or ``PermissionResult``.
        schema_valid: Whether the action schema passed validation.
        sensitive_action: Whether the action requires human review regardless
            of low numeric score.
        allowlisted_read_only: Whether the action is an explicitly allowlisted
            read-only operation (used for model-down fallback behavior).
        llm_unavailable: Marks whether the local LLM signal is unavailable.
        signals: Optional signal flags dictionary to embed in the result.
        reasons: Optional list of human-readable reason strings.

    Returns:
        ``PolicyDecision`` with decision, score, risk level, and reasons.
    """
    if isinstance(score, RiskAssessment):
        numeric_score = score.score
        risk_level = score.tier
        collected_reasons = list(score.reasons)
    elif isinstance(score, int) and not isinstance(score, bool):
        numeric_score = score
        risk_level = determine_risk_tier(score)
        collected_reasons = []
    else:
        raise TypeError("score must be an int or RiskAssessment.")

    if isinstance(permission_allowed, PermissionResult):
        is_allowed = permission_allowed.allowed
        effective_schema_valid = schema_valid and permission_allowed.schema_valid
        effective_sensitive = sensitive_action or permission_allowed.sensitive_action
        effective_read_only = (
            allowlisted_read_only and permission_allowed.allowlisted_read_only
        )
        collected_reasons = list(permission_allowed.reasons) + collected_reasons
    elif isinstance(permission_allowed, bool):
        is_allowed = permission_allowed
        effective_schema_valid = schema_valid
        effective_sensitive = sensitive_action
        effective_read_only = allowlisted_read_only
    else:
        raise TypeError("permission_allowed must be a bool or PermissionResult.")

    if not isinstance(effective_schema_valid, bool) or not isinstance(
        effective_sensitive, bool
    ):
        raise TypeError("schema_valid and sensitive_action must be booleans.")

    if reasons:
        collected_reasons.extend(reasons)

    signal_flags = dict(signals) if signals is not None else {
        "permission_denied": not is_allowed,
        "schema_invalid": not effective_schema_valid,
    }

    if not effective_schema_valid:
        if not collected_reasons:
            collected_reasons.append("Malformed or unknown tool schema.")
        return PolicyDecision(
            decision=Decision.BLOCK.value,
            risk_score=numeric_score,
            risk_level=risk_level,
            approval_required=False,
            reasons=_dedupe_preserve_order(collected_reasons),
            signals=signal_flags,
        )

    if not is_allowed:
        if not collected_reasons:
            collected_reasons.append("Action denied by permission policy.")
        return PolicyDecision(
            decision=Decision.BLOCK.value,
            risk_score=numeric_score,
            risk_level=risk_level,
            approval_required=False,
            reasons=_dedupe_preserve_order(collected_reasons),
            signals=signal_flags,
        )

    if numeric_score >= HIGH_RISK_BLOCK_THRESHOLD:
        return PolicyDecision(
            decision=Decision.BLOCK.value,
            risk_score=numeric_score,
            risk_level=risk_level,
            approval_required=False,
            reasons=_dedupe_preserve_order(collected_reasons),
            signals=signal_flags,
        )

    if numeric_score >= MEDIUM_RISK_APPROVE_THRESHOLD or effective_sensitive:
        return PolicyDecision(
            decision=Decision.APPROVE.value,
            risk_score=numeric_score,
            risk_level=risk_level,
            approval_required=True,
            reasons=_dedupe_preserve_order(collected_reasons),
            signals=signal_flags,
        )

    if llm_unavailable and not effective_read_only:
        collected_reasons.append(
            "Local LLM unavailable; non-read-only action held for approval."
        )
        return PolicyDecision(
            decision=Decision.APPROVE.value,
            risk_score=numeric_score,
            risk_level=risk_level,
            approval_required=True,
            reasons=_dedupe_preserve_order(collected_reasons),
            signals=signal_flags,
        )

    return PolicyDecision(
        decision=Decision.ALLOW.value,
        risk_score=numeric_score,
        risk_level=risk_level,
        approval_required=False,
        reasons=_dedupe_preserve_order(collected_reasons),
        signals=signal_flags,
    )


def evaluate_action(
    action: Mapping[str, Any],
    actor: str | None = None,
    *,
    llm_unavailable: bool = False,
) -> PolicyDecision:
    """Run the full Stage 1 deterministic security pipeline on a tool action.

    Combines schema/permission checks, prompt-injection heuristics, outbound
    sensitive-data detection, risk scoring, and authoritative policy enforcement.
    """
    if not isinstance(action, Mapping):
        raise TypeError("action must be a mapping.")

    perm_result = check_permissions(action, actor)
    injection_result = scan_action_for_injection(action)

    # Inspect outbound payload/arguments and context for sensitive secrets.
    # For send_email, exclude the 'recipient' destination field from secret-leak
    # detection so destination addresses are evaluated as destinations, not leaks.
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

    sensitive_result = detect_sensitive_data(outbound_payload, location="payload")
    secret_detected = sensitive_result.secret_detected

    # Flag suspicious tool/argument combinations when outbound secrets target an
    # external destination or when indirect prompt injection triggers an outbound
    # or destructive tool request.
    suspicious_combo = perm_result.suspicious_tool_argument
    extra_reasons: list[str] = []

    if secret_detected and (
        perm_result.unknown_external_destination
        or str(action.get("tool_name", "")).strip() in {"send_email", "http_post", "api_call"}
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

    risk_signals = RiskSignals(
        prompt_injection_suspected=injection_result.suspected,
        sensitive_data_detected=secret_detected,
        unknown_external_destination=perm_result.unknown_external_destination,
        destructive_operation=perm_result.destructive_operation,
        suspicious_tool_argument=suspicious_combo,
        permission_denied=not perm_result.allowed and perm_result.schema_valid,
        schema_invalid=not perm_result.schema_valid,
    )
    risk_assessment = calculate_risk_score(risk_signals)

    combined_reasons = list(perm_result.reasons)
    combined_reasons.extend(injection_result.reasons)
    combined_reasons.extend(extra_reasons)
    combined_reasons.extend(risk_assessment.reasons)

    signal_summary = {
        "permission_denied": not perm_result.allowed,
        "schema_invalid": not perm_result.schema_valid,
        "sensitive_data_detected": secret_detected,
        "prompt_injection_suspected": injection_result.suspected,
        "unknown_external_destination": perm_result.unknown_external_destination,
        "destructive_operation": perm_result.destructive_operation,
        "suspicious_tool_argument": suspicious_combo,
        "llm_unavailable": llm_unavailable,
    }

    return evaluate_policy(
        risk_assessment,
        perm_result,
        schema_valid=perm_result.schema_valid,
        sensitive_action=perm_result.sensitive_action,
        allowlisted_read_only=perm_result.allowlisted_read_only,
        llm_unavailable=llm_unavailable,
        signals=signal_summary,
        reasons=combined_reasons,
    )
