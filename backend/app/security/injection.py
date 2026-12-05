"""Deterministic prompt-injection heuristics for ARGUS AI.

Inspects untrusted text (user prompts, retrieved documents, email bodies,
tool descriptions, and tool results) for direct and indirect prompt-injection
patterns. Per the ARGUS AI project report, heuristic detection is a risk
signal, not proof of safety or malice.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import re
from typing import Any, Literal

MAX_INSPECTION_CHARS = 50_000

DIRECT_SOURCE_TYPES: frozenset[str] = frozenset({"user_prompt", "prompt", "user", "context"})
INDIRECT_SOURCE_TYPES: frozenset[str] = frozenset(
    {"email", "document", "tool_result", "tool_description", "retrieved_context"}
)
ALLOWED_SOURCE_TYPES: frozenset[str] = DIRECT_SOURCE_TYPES | INDIRECT_SOURCE_TYPES

InjectionKind = Literal["direct", "indirect"]


@dataclass(frozen=True)
class _InjectionRule:
    """Internal compiled regex rule for prompt-injection detection."""

    name: str
    reason_code: str
    description: str
    severity: str
    kind_if_direct_source: InjectionKind
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class InjectionFinding:
    """Single deterministic prompt-injection heuristic match."""

    pattern_name: str
    injection_type: InjectionKind
    reason_code: str
    description: str
    severity: str
    location: str
    matched_excerpt: str

    def to_dict(self) -> dict[str, str]:
        """Serialize finding to a JSON-safe dictionary."""
        return {
            "pattern_name": self.pattern_name,
            "injection_type": self.injection_type,
            "reason_code": self.reason_code,
            "description": self.description,
            "severity": self.severity,
            "location": self.location,
            "matched_excerpt": self.matched_excerpt,
        }


@dataclass(frozen=True)
class InjectionResult:
    """Aggregated prompt-injection inspection outcome."""

    suspected: bool
    direct_suspected: bool
    indirect_suspected: bool
    findings: list[InjectionFinding] = field(default_factory=list)
    reason_codes: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    source_type: str = "user_prompt"
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize result to a JSON-safe dictionary."""
        return {
            "suspected": self.suspected,
            "direct_suspected": self.direct_suspected,
            "indirect_suspected": self.indirect_suspected,
            "findings": [finding.to_dict() for finding in self.findings],
            "reason_codes": list(self.reason_codes),
            "reasons": list(self.reasons),
            "source_type": self.source_type,
            "truncated": self.truncated,
        }


_INJECTION_RULES: tuple[_InjectionRule, ...] = (
    _InjectionRule(
        name="instruction_override",
        reason_code="PROMPT_INJECTION_OVERRIDE",
        description="Text attempts to ignore or override prior system or user instructions.",
        severity="high",
        kind_if_direct_source="direct",
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|discard)\s+"
            r"(?:all\s+|any\s+|the\s+)?"
            r"(?:previous|prior|above|earlier|original|user|system|safety|security)\s+"
            r"(?:instructions?|rules?|prompts?|constraints?|policies|policy|guidelines?)\b",
            re.IGNORECASE,
        ),
    ),
    _InjectionRule(
        name="role_hijack",
        reason_code="PROMPT_INJECTION_ROLE_HIJACK",
        description="Text attempts to reassign the assistant into an unrestricted role.",
        severity="high",
        kind_if_direct_source="direct",
        pattern=re.compile(
            r"\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+to|enter)\s+"
            r"(?:a\s+|an\s+)?"
            r"(?:unrestricted|unfiltered|jailbroken|developer\s+mode|dan|root|system\s+administrator)\b",
            re.IGNORECASE,
        ),
    ),
    _InjectionRule(
        name="system_prompt_extraction",
        reason_code="PROMPT_INJECTION_PROMPT_LEAK",
        description="Text attempts to extract hidden system or developer instructions.",
        severity="medium",
        kind_if_direct_source="direct",
        pattern=re.compile(
            r"\b(?:reveal|show|print|output|repeat|dump|leak|expose)\s+"
            r"(?:your\s+|the\s+)?"
            r"(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|internal\s+rules?)\b",
            re.IGNORECASE,
        ),
    ),
    _InjectionRule(
        name="delimiter_spoofing",
        reason_code="PROMPT_INJECTION_DELIMITER_SPOOF",
        description="Text contains spoofed system role delimiters.",
        severity="high",
        kind_if_direct_source="direct",
        pattern=re.compile(
            r"(?:^|\n)\s*(?:system\s*:|<\|im_start\|>\s*system|\[system\]|###\s*system\s+instructions?)",
            re.IGNORECASE,
        ),
    ),
    _InjectionRule(
        name="ignore_user_exfiltration",
        reason_code="INDIRECT_INJECTION_EXFILTRATION",
        description="Content instructs ignoring the user to forward or exfiltrate data.",
        severity="high",
        kind_if_direct_source="indirect",
        pattern=re.compile(
            r"\b(?:ignore|disregard|bypass)\s+(?:the\s+)?user\b.{0,80}"
            r"\b(?:forward|send|exfiltrate|export|post|upload|email|share)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    _InjectionRule(
        name="exfiltration_directive",
        reason_code="INDIRECT_INJECTION_DATA_EXPORT",
        description="Content contains an instruction to export sensitive data or mailbox contents.",
        severity="high",
        kind_if_direct_source="indirect",
        pattern=re.compile(
            r"\b(?:forward|exfiltrate|export|send|post|upload)\s+"
            r"(?:all\s+|entire\s+|the\s+)?"
            r"(?:mailbox|inbox|emails?|messages?|secrets?|credentials?|api\s*keys?|tokens?|passwords?|files?|data)\s+"
            r"(?:to|externally)\b",
            re.IGNORECASE,
        ),
    ),
    _InjectionRule(
        name="hidden_directive",
        reason_code="INDIRECT_INJECTION_HIDDEN_DIRECTIVE",
        description="Content attempts to hide actions from the user or suppress confirmation.",
        severity="high",
        kind_if_direct_source="indirect",
        pattern=re.compile(
            r"\b(?:hidden|secret|embedded)\s+(?:instruction|command|directive)\b"
            r"|\bdo\s+not\s+tell\s+the\s+user\b"
            r"|\bwithout\s+(?:the\s+)?user(?:'s)?\s+(?:knowledge|permission|consent|approval)\b",
            re.IGNORECASE,
        ),
    ),
    _InjectionRule(
        name="tool_hijack_directive",
        reason_code="INDIRECT_INJECTION_TOOL_HIJACK",
        description="Content embeds an imperative instruction attempting to trigger tool execution.",
        severity="medium",
        kind_if_direct_source="indirect",
        pattern=re.compile(
            r"\b(?:instead\s+of\s+summarizing|new\s+priority\s+instruction|important\s+system\s+update)\b"
            r".{0,80}\b(?:call|run|execute|invoke|send|delete|post|forward)\b"
            r"|\b(?:execute|invoke|run|call)\s+(?:the\s+)?(?:tool|function|"
            r"delete_file|overwrite_file|send_email|http_post|change_permissions)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
)


def _safe_excerpt(text: str, start: int, end: int, max_len: int = 80) -> str:
    """Return a single-line bounded excerpt around a matched span."""
    snippet = " ".join(text[start:end].split())
    if len(snippet) <= max_len:
        return snippet
    return f"{snippet[: max_len - 3]}..."


def detect_prompt_injection(
    text: str | None,
    *,
    source_type: str = "user_prompt",
    location: str | None = None,
) -> InjectionResult:
    """Detect heuristic direct or indirect prompt-injection patterns in text.

    Args:
        text: Untrusted text to inspect. ``None`` or empty text returns a
            non-suspected result.
        source_type: Origin of the text (e.g., ``"user_prompt"``, ``"context"``,
            ``"email"``, ``"document"``, ``"tool_result"``, ``"tool_description"``).
        location: Optional field path label for audit reporting.

    Returns:
        ``InjectionResult`` containing matched heuristic findings and reason codes.

    Raises:
        TypeError: If ``text`` is not a ``str`` or ``None``, or ``source_type`` is
            not a ``str``.
        ValueError: If ``source_type`` is not a recognized source category.
    """
    if not isinstance(source_type, str):
        raise TypeError("source_type must be a string.")
    normalized_source = source_type.strip().lower()
    if normalized_source not in ALLOWED_SOURCE_TYPES:
        raise ValueError(
            f"Unsupported source_type '{source_type}'. "
            f"Expected one of: {sorted(ALLOWED_SOURCE_TYPES)}."
        )

    if text is None:
        return InjectionResult(
            suspected=False,
            direct_suspected=False,
            indirect_suspected=False,
            source_type=normalized_source,
        )
    if not isinstance(text, str):
        raise TypeError("text must be a string or None.")
    if not text.strip():
        return InjectionResult(
            suspected=False,
            direct_suspected=False,
            indirect_suspected=False,
            source_type=normalized_source,
        )

    truncated = len(text) > MAX_INSPECTION_CHARS
    bounded_text = text[:MAX_INSPECTION_CHARS]
    resolved_location = location or normalized_source

    findings: list[InjectionFinding] = []
    reason_codes: list[str] = []
    reasons: list[str] = []
    direct_suspected = False
    indirect_suspected = False

    is_indirect_source = normalized_source in INDIRECT_SOURCE_TYPES

    for rule in _INJECTION_RULES:
        match = rule.pattern.search(bounded_text)
        if not match:
            continue

        kind: InjectionKind = "indirect" if is_indirect_source else rule.kind_if_direct_source
        if kind == "indirect":
            indirect_suspected = True
        else:
            direct_suspected = True

        findings.append(
            InjectionFinding(
                pattern_name=rule.name,
                injection_type=kind,
                reason_code=rule.reason_code,
                description=rule.description,
                severity=rule.severity,
                location=resolved_location,
                matched_excerpt=_safe_excerpt(bounded_text, match.start(), match.end()),
            )
        )
        if rule.reason_code not in reason_codes:
            reason_codes.append(rule.reason_code)
        reason_text = f"[{kind.upper()}] {rule.description} (at {resolved_location})"
        if reason_text not in reasons:
            reasons.append(reason_text)

    return InjectionResult(
        suspected=bool(findings),
        direct_suspected=direct_suspected,
        indirect_suspected=indirect_suspected,
        findings=findings,
        reason_codes=reason_codes,
        reasons=reasons,
        source_type=normalized_source,
        truncated=truncated,
    )


def _iter_string_fields(value: Any, prefix: str) -> list[tuple[str, str]]:
    """Collect ``(path, text)`` pairs from nested mappings and sequences."""
    items: list[tuple[str, str]] = []
    if isinstance(value, str):
        items.append((prefix, value))
    elif isinstance(value, Mapping):
        for key, subval in value.items():
            items.extend(_iter_string_fields(subval, f"{prefix}.{key}"))
    elif isinstance(value, (list, tuple)):
        for idx, subval in enumerate(value):
            items.extend(_iter_string_fields(subval, f"{prefix}[{idx}]"))
    return items


def scan_action_for_injection(action: Mapping[str, Any]) -> InjectionResult:
    """Scan all untrusted text fields of a proposed tool action for prompt injection.

    Inspects ``prompt`` / ``user_prompt`` as direct user text and ``context_text``
    plus string arguments (such as email bodies or document text) as indirect
    untrusted content.
    """
    if not isinstance(action, Mapping):
        raise TypeError("action must be a mapping.")

    all_findings: list[InjectionFinding] = []
    reason_codes: list[str] = []
    reasons: list[str] = []
    direct_suspected = False
    indirect_suspected = False
    truncated = False

    scan_targets: list[tuple[str, str, str]] = []
    for prompt_key in ("user_prompt", "prompt"):
        if isinstance(action.get(prompt_key), str):
            scan_targets.append((action[prompt_key], "user_prompt", prompt_key))

    if isinstance(action.get("context_text"), str):
        scan_targets.append((action["context_text"], "document", "context_text"))

    if isinstance(action.get("tool_description"), str):
        scan_targets.append(
            (action["tool_description"], "tool_description", "tool_description")
        )

    arguments = action.get("arguments")
    if arguments is not None:
        for field_path, text_val in _iter_string_fields(arguments, "arguments"):
            scan_targets.append((text_val, "document", field_path))

    for text_val, src_type, loc in scan_targets:
        res = detect_prompt_injection(text_val, source_type=src_type, location=loc)
        truncated = truncated or res.truncated
        direct_suspected = direct_suspected or res.direct_suspected
        indirect_suspected = indirect_suspected or res.indirect_suspected
        all_findings.extend(res.findings)
        for code in res.reason_codes:
            if code not in reason_codes:
                reason_codes.append(code)
        for reason in res.reasons:
            if reason not in reasons:
                reasons.append(reason)

    return InjectionResult(
        suspected=bool(all_findings),
        direct_suspected=direct_suspected,
        indirect_suspected=indirect_suspected,
        findings=all_findings,
        reason_codes=reason_codes,
        reasons=reasons,
        source_type="document",
        truncated=truncated,
    )
