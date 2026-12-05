"""Unit tests for security.risk heuristic scoring and tier assignment."""

import pytest

from app.security.risk import (
    RiskSignals,
    RiskTier,
    calculate_risk_score,
    determine_risk_tier,
)


def test_zero_signals_yields_low_risk() -> None:
    assessment = calculate_risk_score(RiskSignals())
    assert assessment.score == 0
    assert assessment.tier == RiskTier.LOW.value
    assert assessment.hard_deny is False
    assert assessment.breakdown == {}


def test_report_signal_weights_and_medium_tier() -> None:
    # Prompt injection (+25) + unknown destination (+20) = 45 (MEDIUM)
    assessment = calculate_risk_score(
        {
            "prompt_injection_suspected": True,
            "unknown_external_destination": True,
        }
    )
    assert assessment.score == 45
    assert assessment.tier == RiskTier.MEDIUM.value
    assert assessment.breakdown == {
        "prompt_injection_suspected": 25,
        "unknown_external_destination": 20,
    }


def test_high_tier_and_score_clamping_at_100() -> None:
    # 25 + 35 + 20 + 40 + 20 = 140 -> clamped to 100
    assessment = calculate_risk_score(
        RiskSignals(
            prompt_injection_suspected=True,
            sensitive_data_detected=True,
            unknown_external_destination=True,
            destructive_operation=True,
            suspicious_tool_argument=True,
        )
    )
    assert assessment.score == 100
    assert assessment.tier == RiskTier.HIGH.value


def test_hard_deny_flags_do_not_require_points() -> None:
    assessment = calculate_risk_score(
        RiskSignals(permission_denied=True, schema_invalid=False)
    )
    assert assessment.score == 0
    assert assessment.hard_deny is True
    assert "Permission denied by policy rule (hard deny)" in assessment.reasons


def test_tier_boundary_thresholds() -> None:
    assert determine_risk_tier(0) == "LOW"
    assert determine_risk_tier(30) == "LOW"
    assert determine_risk_tier(31) == "MEDIUM"
    assert determine_risk_tier(70) == "MEDIUM"
    assert determine_risk_tier(71) == "HIGH"
    assert determine_risk_tier(100) == "HIGH"


def test_invalid_risk_inputs_raise_errors() -> None:
    with pytest.raises(TypeError):
        calculate_risk_score(["invalid"])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        calculate_risk_score({"prompt_injection_suspected": "yes"})
    with pytest.raises(ValueError):
        determine_risk_tier(101)
    with pytest.raises(TypeError):
        determine_risk_tier(True)
