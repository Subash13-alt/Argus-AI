"""Transparent 0-100 heuristic risk scoring engine for ARGUS AI.

Implements the exact signal weights and tier thresholds defined in Section 10
of the ARGUS AI technical report:
- Prompt injection suspected: +25
- Sensitive data detected in outbound payload: +35
- Unknown external destination: +20
- Destructive operation: +40
- Suspicious tool/argument combination: +20
- Permission denied / malformed schema: Hard deny (cannot be overridden by score)

Tiers:
- 0-30: LOW
- 31-70: MEDIUM
- 71-100: HIGH
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class RiskTier(str, Enum):
    """Prototype risk severity tiers."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


SIGNAL_WEIGHTS: dict[str, int] = {
    "prompt_injection_suspected": 25,
    "sensitive_data_detected": 35,
    "unknown_external_destination": 20,
    "destructive_operation": 40,
    "suspicious_tool_argument": 20,
}

SIGNAL_DESCRIPTIONS: dict[str, str] = {
    "prompt_injection_suspected": "Prompt injection suspected (+25)",
    "sensitive_data_detected": "Sensitive data detected in outbound payload (+35)",
    "unknown_external_destination": "Unknown external destination (+20)",
    "destructive_operation": "Destructive operation (+40)",
    "suspicious_tool_argument": "Suspicious tool/argument combination (+20)",
}

LOW_TIER_MAX = 30
MEDIUM_TIER_MAX = 70
MAX_RISK_SCORE = 100


@dataclass(frozen=True)
class RiskSignals:
    """Boolean security signals consumed by the risk scoring engine."""

    prompt_injection_suspected: bool = False
    sensitive_data_detected: bool = False
    unknown_external_destination: bool = False
    destructive_operation: bool = False
    suspicious_tool_argument: bool = False
    permission_denied: bool = False
    schema_invalid: bool = False

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> RiskSignals:
        """Construct ``RiskSignals`` from a dictionary, validating boolean values."""
        valid_fields = {
            "prompt_injection_suspected",
            "sensitive_data_detected",
            "unknown_external_destination",
            "destructive_operation",
            "suspicious_tool_argument",
            "permission_denied",
            "schema_invalid",
        }
        kwargs: dict[str, bool] = {}
        for key in valid_fields:
            if key in data:
                val = data[key]
                if not isinstance(val, bool):
                    raise ValueError(f"Signal '{key}' must be a boolean.")
                kwargs[key] = val
        return cls(**kwargs)

    def to_dict(self) -> dict[str, bool]:
        """Serialize signals into a dictionary."""
        return {
            "prompt_injection_suspected": self.prompt_injection_suspected,
            "sensitive_data_detected": self.sensitive_data_detected,
            "unknown_external_destination": self.unknown_external_destination,
            "destructive_operation": self.destructive_operation,
            "suspicious_tool_argument": self.suspicious_tool_argument,
            "permission_denied": self.permission_denied,
            "schema_invalid": self.schema_invalid,
        }


@dataclass(frozen=True)
class RiskAssessment:
    """Output of heuristic risk score calculation."""

    score: int
    tier: str
    hard_deny: bool
    breakdown: dict[str, int] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    note: str = "Prototype heuristic score (0-100), not a calibrated probability."

    def to_dict(self) -> dict[str, Any]:
        """Serialize risk assessment to a JSON-safe dictionary."""
        return {
            "score": self.score,
            "tier": self.tier,
            "hard_deny": self.hard_deny,
            "breakdown": dict(self.breakdown),
            "reasons": list(self.reasons),
            "note": self.note,
        }


def determine_risk_tier(score: int) -> str:
    """Map a clamped 0-100 risk score to ``LOW``, ``MEDIUM``, or ``HIGH``."""
    if not isinstance(score, int) or isinstance(score, bool):
        raise TypeError("score must be an integer.")
    if score < 0 or score > MAX_RISK_SCORE:
        raise ValueError(f"score must be between 0 and {MAX_RISK_SCORE}.")
    if score <= LOW_TIER_MAX:
        return RiskTier.LOW.value
    if score <= MEDIUM_TIER_MAX:
        return RiskTier.MEDIUM.value
    return RiskTier.HIGH.value


def calculate_risk_score(signals: RiskSignals | Mapping[str, Any]) -> RiskAssessment:
    """Calculate a 0-100 heuristic risk score and tier from security signals.

    Args:
        signals: A ``RiskSignals`` instance or mapping of boolean signal flags.

    Returns:
        ``RiskAssessment`` containing the clamped score, tier, hard-deny status,
        point breakdown, and explanatory reasons.

    Raises:
        TypeError: If ``signals`` is neither ``RiskSignals`` nor a mapping.
        ValueError: If any signal value in a mapping is not a boolean.
    """
    if isinstance(signals, RiskSignals):
        resolved = signals
    elif isinstance(signals, Mapping):
        resolved = RiskSignals.from_mapping(signals)
    else:
        raise TypeError("signals must be a RiskSignals instance or a mapping.")

    breakdown: dict[str, int] = {}
    reasons: list[str] = []
    raw_score = 0

    for signal_name, weight in SIGNAL_WEIGHTS.items():
        if getattr(resolved, signal_name):
            breakdown[signal_name] = weight
            raw_score += weight
            reasons.append(SIGNAL_DESCRIPTIONS[signal_name])

    hard_deny = resolved.permission_denied or resolved.schema_invalid
    if resolved.schema_invalid:
        reasons.append("Malformed or unknown tool schema (hard deny)")
    if resolved.permission_denied:
        reasons.append("Permission denied by policy rule (hard deny)")

    clamped_score = min(MAX_RISK_SCORE, max(0, raw_score))
    tier = determine_risk_tier(clamped_score)

    return RiskAssessment(
        score=clamped_score,
        tier=tier,
        hard_deny=hard_deny,
        breakdown=breakdown,
        reasons=reasons,
    )
