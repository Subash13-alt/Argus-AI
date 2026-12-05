"""Deterministic sensitive-data detection and log redaction for ARGUS AI.

Detects API keys, passwords, tokens, JWTs, private keys, and email addresses
in outbound payloads or nested action arguments. Raw secret values are never
included in returned findings or redacted log payloads.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
import re
from typing import Any

MAX_SCAN_CHARS = 100_000


class SensitiveDataType(str, Enum):
    """Supported sensitive-data categories."""

    API_KEY = "API_KEY"
    PASSWORD = "PASSWORD"
    TOKEN = "TOKEN"
    JWT = "JWT"
    PRIVATE_KEY = "PRIVATE_KEY"
    EMAIL = "EMAIL"


SECRET_DATA_TYPES: frozenset[SensitiveDataType] = frozenset(
    {
        SensitiveDataType.API_KEY,
        SensitiveDataType.PASSWORD,
        SensitiveDataType.TOKEN,
        SensitiveDataType.JWT,
        SensitiveDataType.PRIVATE_KEY,
    }
)


@dataclass(frozen=True)
class _SecretRule:
    """Internal regex rule for sensitive-data detection."""

    name: str
    data_type: SensitiveDataType
    pattern: re.Pattern[str]
    redact_group: int | None = None


@dataclass(frozen=True)
class SensitiveFinding:
    """Metadata describing a detected sensitive value without exposing it."""

    data_type: SensitiveDataType
    location: str
    pattern_name: str
    start: int
    end: int
    redacted_label: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding metadata without any raw secret content."""
        return {
            "data_type": self.data_type.value,
            "location": self.location,
            "pattern_name": self.pattern_name,
            "start": self.start,
            "end": self.end,
            "redacted_label": self.redacted_label,
        }


@dataclass(frozen=True)
class SensitiveDataResult:
    """Aggregated sensitive-data inspection result."""

    detected: bool
    secret_detected: bool
    pii_detected: bool
    findings: list[SensitiveFinding] = field(default_factory=list)
    detected_types: list[str] = field(default_factory=list)
    locations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize detection summary without exposing raw secrets."""
        return {
            "detected": self.detected,
            "secret_detected": self.secret_detected,
            "pii_detected": self.pii_detected,
            "detected_types": list(self.detected_types),
            "locations": list(self.locations),
            "findings": [finding.to_dict() for finding in self.findings],
        }


def _redaction_tag(data_type: SensitiveDataType) -> str:
    """Return standardized redaction placeholder for a sensitive-data type."""
    return f"[REDACTED:{data_type.value}]"


_SENSITIVE_RULES: tuple[_SecretRule, ...] = (
    # Private keys (full PEM block or header)
    _SecretRule(
        name="pem_private_key_block",
        data_type=SensitiveDataType.PRIVATE_KEY,
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r"(?:[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)?",
            re.IGNORECASE,
        ),
    ),
    # JSON Web Tokens (3 base64url segments starting with eyJ)
    _SecretRule(
        name="jwt_token",
        data_type=SensitiveDataType.JWT,
        pattern=re.compile(
            r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b"
        ),
    ),
    # Provider-specific API keys
    _SecretRule(
        name="provider_api_key",
        data_type=SensitiveDataType.API_KEY,
        pattern=re.compile(
            r"\b(?:"
            r"sk-proj-[A-Za-z0-9_-]{16,}"
            r"|sk-(?:live|test)_[A-Za-z0-9]{16,}"
            r"|sk-[A-Za-z0-9_-]{16,}"
            r"|pk_(?:live|test)_[A-Za-z0-9]{16,}"
            r"|AKIA[0-9A-Z]{16}"
            r"|gh[pousr]_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
            r"|AIza[0-9A-Za-z\-_]{35}"
            r"|xox[baprs]-[A-Za-z0-9-]{10,}"
            r")\b"
        ),
    ),
    # Inline API key assignment
    _SecretRule(
        name="inline_api_key",
        data_type=SensitiveDataType.API_KEY,
        pattern=re.compile(
            r"(?i)\b(?:api[_-]?key|x-api-key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{10,})['\"]?"
        ),
        redact_group=1,
    ),
    # Bearer & inline tokens
    _SecretRule(
        name="bearer_token",
        data_type=SensitiveDataType.TOKEN,
        pattern=re.compile(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{12,}=*)"),
        redact_group=1,
    ),
    _SecretRule(
        name="inline_token",
        data_type=SensitiveDataType.TOKEN,
        pattern=re.compile(
            r"(?i)\b(?:access[_-]?token|refresh[_-]?token|auth[_-]?token|"
            r"secret[_-]?token|session[_-]?token|oauth[_-]?token|bot[_-]?token|token)"
            r"\s*[:=]\s*['\"]?([A-Za-z0-9\-._~+/]{8,}=*)['\"]?"
        ),
        redact_group=1,
    ),
    # Inline password assignments
    _SecretRule(
        name="inline_password",
        data_type=SensitiveDataType.PASSWORD,
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|passphrase|db_pass|client_secret)\s*[:=]\s*"
            r"['\"]?([^\s'\",;}{]{4,})['\"]?"
        ),
        redact_group=1,
    ),
    # Email addresses
    _SecretRule(
        name="email_address",
        data_type=SensitiveDataType.EMAIL,
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
)

_KEY_NAME_TO_TYPE: dict[str, SensitiveDataType] = {
    "api_key": SensitiveDataType.API_KEY,
    "apikey": SensitiveDataType.API_KEY,
    "x-api-key": SensitiveDataType.API_KEY,
    "x_api_key": SensitiveDataType.API_KEY,
    "password": SensitiveDataType.PASSWORD,
    "passwd": SensitiveDataType.PASSWORD,
    "pwd": SensitiveDataType.PASSWORD,
    "passphrase": SensitiveDataType.PASSWORD,
    "secret": SensitiveDataType.PASSWORD,
    "client_secret": SensitiveDataType.PASSWORD,
    "token": SensitiveDataType.TOKEN,
    "access_token": SensitiveDataType.TOKEN,
    "refresh_token": SensitiveDataType.TOKEN,
    "auth_token": SensitiveDataType.TOKEN,
    "bearer_token": SensitiveDataType.TOKEN,
    "secret_token": SensitiveDataType.TOKEN,
    "jwt": SensitiveDataType.JWT,
    "id_token": SensitiveDataType.JWT,
    "private_key": SensitiveDataType.PRIVATE_KEY,
}


def _spans_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    """Return True if two half-open character intervals overlap."""
    return a_start < b_end and b_start < a_end


def _is_already_redacted(text: str) -> bool:
    """Return True if a string value is already an ARGUS redaction placeholder."""
    stripped = text.strip()
    return stripped.startswith("[REDACTED:") and stripped.endswith("]")


def _find_string_matches(
    text: str, location: str
) -> list[tuple[int, int, SensitiveFinding]]:
    """Find non-overlapping sensitive spans in a single string."""
    bounded = text[:MAX_SCAN_CHARS]
    matched: list[tuple[int, int, SensitiveFinding]] = []

    for rule in _SENSITIVE_RULES:
        for match in rule.pattern.finditer(bounded):
            group_idx = rule.redact_group if rule.redact_group is not None else 0
            start, end = match.span(group_idx)
            if start < 0 or end <= start:
                continue
            fragment = bounded[start:end]
            if _is_already_redacted(fragment):
                continue
            if any(_spans_overlap(start, end, s, e) for s, e, _ in matched):
                continue

            finding = SensitiveFinding(
                data_type=rule.data_type,
                location=location,
                pattern_name=rule.name,
                start=start,
                end=end,
                redacted_label=_redaction_tag(rule.data_type),
            )
            matched.append((start, end, finding))

    matched.sort(key=lambda item: item[0])
    return matched


def _scan_recursive(
    value: Any,
    location: str,
    findings: list[SensitiveFinding],
    *,
    parent_key: str | None = None,
) -> None:
    """Recursively collect sensitive-data findings from strings, mappings, and lists."""
    if value is None or isinstance(value, (bool, int, float)):
        return

    if isinstance(value, str):
        if not value or _is_already_redacted(value):
            return
        matches = _find_string_matches(value, location)
        if matches:
            findings.extend(finding for _, _, finding in matches)
            return

        if parent_key is not None:
            key_type = _KEY_NAME_TO_TYPE.get(parent_key.strip().lower())
            if key_type is not None and value.strip():
                findings.append(
                    SensitiveFinding(
                        data_type=key_type,
                        location=location,
                        pattern_name="sensitive_field_name",
                        start=0,
                        end=len(value),
                        redacted_label=_redaction_tag(key_type),
                    )
                )
        return

    if isinstance(value, Mapping):
        for key, subval in value.items():
            key_str = str(key)
            _scan_recursive(
                subval,
                f"{location}.{key_str}",
                findings,
                parent_key=key_str,
            )
        return

    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _scan_recursive(item, f"{location}[{idx}]", findings)
        return

    raise TypeError(
        f"Unsupported payload type '{type(value).__name__}' at '{location}'. "
        "Expected str, dict/Mapping, list, tuple, scalar, or None."
    )


def detect_sensitive_data(
    payload: str | Mapping[str, Any] | list[Any] | tuple[Any, ...] | None,
    *,
    location: str = "payload",
) -> SensitiveDataResult:
    """Detect API keys, passwords, tokens, JWTs, private keys, and emails.

    Args:
        payload: Text or nested mapping/sequence to inspect.
        location: Root label used in finding location paths.

    Returns:
        ``SensitiveDataResult`` containing detected types and locations without
        exposing raw secret values.

    Raises:
        TypeError: If ``payload`` (or a nested element) has an unsupported type,
            or ``location`` is not a string.
    """
    if not isinstance(location, str):
        raise TypeError("location must be a string.")
    if payload is None:
        return SensitiveDataResult(
            detected=False,
            secret_detected=False,
            pii_detected=False,
        )

    findings: list[SensitiveFinding] = []
    _scan_recursive(payload, location, findings)

    detected_types: list[str] = []
    locations: list[str] = []
    secret_detected = False
    pii_detected = False

    for finding in findings:
        type_str = finding.data_type.value
        if type_str not in detected_types:
            detected_types.append(type_str)
        if finding.location not in locations:
            locations.append(finding.location)
        if finding.data_type in SECRET_DATA_TYPES:
            secret_detected = True
        elif finding.data_type == SensitiveDataType.EMAIL:
            pii_detected = True

    return SensitiveDataResult(
        detected=bool(findings),
        secret_detected=secret_detected,
        pii_detected=pii_detected,
        findings=findings,
        detected_types=detected_types,
        locations=locations,
    )


def _redact_string(text: str, *, parent_key: str | None = None) -> str:
    """Redact all detected sensitive spans within a string."""
    if not text or _is_already_redacted(text):
        return text

    matches = _find_string_matches(text, "payload")
    if not matches:
        if parent_key is not None:
            key_type = _KEY_NAME_TO_TYPE.get(parent_key.strip().lower())
            if key_type is not None and text.strip():
                return _redaction_tag(key_type)
        return text

    parts: list[str] = []
    cursor = 0
    for start, end, finding in matches:
        parts.append(text[cursor:start])
        parts.append(finding.redacted_label)
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def redact_for_log(payload: Any, *, _parent_key: str | None = None) -> Any:
    """Return a deep copy of ``payload`` with sensitive values redacted for logs.

    Args:
        payload: Text, mapping, sequence, or scalar to redact.

    Returns:
        Redacted copy safe for audit logs, alerts, and LLM context minimization.

    Raises:
        TypeError: If ``payload`` contains an unsupported object type.
    """
    if payload is None or isinstance(payload, (bool, int, float)):
        return payload
    if isinstance(payload, str):
        return _redact_string(payload, parent_key=_parent_key)
    if isinstance(payload, Mapping):
        return {
            str(key): redact_for_log(subval, _parent_key=str(key))
            for key, subval in payload.items()
        }
    if isinstance(payload, list):
        return [redact_for_log(item) for item in payload]
    if isinstance(payload, tuple):
        return [redact_for_log(item) for item in payload]

    raise TypeError(
        f"Unsupported payload type '{type(payload).__name__}' for redaction."
    )
