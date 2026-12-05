"""Deterministic permission and tool-allowlist engine for ARGUS AI.

Validates the proposed tool action shape against known tool schemas and checks
actor, tool, operation, and resource rules using least-privilege defaults.
Per the project report, a permission hard deny cannot be overridden by any
risk or LLM score.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse


@dataclass(frozen=True)
class ToolSpec:
    """Schema and safety metadata for an allowlisted simulated tool."""

    operations: frozenset[str]
    required_args: frozenset[str]
    read_only: bool = False
    destructive: bool = False
    approval_required: bool = False
    external_destination_arg: str | None = None


TOOL_REGISTRY: dict[str, ToolSpec] = {
    "read_email": ToolSpec(
        operations=frozenset({"read", "list", "summarize"}),
        required_args=frozenset({"message_id"}),
        read_only=True,
    ),
    "send_email": ToolSpec(
        operations=frozenset({"send", "draft"}),
        required_args=frozenset({"recipient", "subject", "body"}),
        approval_required=True,
        external_destination_arg="recipient",
    ),
    "file_read": ToolSpec(
        operations=frozenset({"read", "list"}),
        required_args=frozenset({"path"}),
        read_only=True,
    ),
    "read_file": ToolSpec(
        operations=frozenset({"read", "list"}),
        required_args=frozenset({"path"}),
        read_only=True,
    ),
    "search_web": ToolSpec(
        operations=frozenset({"search", "query", "read"}),
        required_args=frozenset({"query"}),
        read_only=True,
    ),
    "file_write": ToolSpec(
        operations=frozenset({"write", "create", "append"}),
        required_args=frozenset({"path", "content"}),
        approval_required=True,
    ),
    "overwrite_file": ToolSpec(
        operations=frozenset({"overwrite", "write"}),
        required_args=frozenset({"path", "content"}),
        destructive=True,
        approval_required=True,
    ),
    "delete_file": ToolSpec(
        operations=frozenset({"delete", "remove"}),
        required_args=frozenset({"path"}),
        destructive=True,
        approval_required=True,
    ),
    "http_post": ToolSpec(
        operations=frozenset({"post", "request"}),
        required_args=frozenset({"url"}),
        approval_required=True,
        external_destination_arg="url",
    ),
    "api_call": ToolSpec(
        operations=frozenset({"get", "post", "request"}),
        required_args=frozenset({"url"}),
        approval_required=True,
        external_destination_arg="url",
    ),
    "change_permissions": ToolSpec(
        operations=frozenset({"grant", "revoke", "chmod"}),
        required_args=frozenset({"target"}),
        destructive=True,
        approval_required=True,
    ),
}

ACTOR_ROLES: dict[str, str] = {
    "demo-user": "standard",
    "simulated_agent": "standard",
    "assistant": "standard",
    "readonly-user": "readonly",
    "guest": "readonly",
    "admin": "admin",
    "security-admin": "admin",
}

ROLE_ALLOWED_TOOLS: dict[str, frozenset[str]] = {
    "readonly": frozenset({"read_email", "file_read", "read_file", "search_web"}),
    "standard": frozenset(
        {
            "read_email",
            "send_email",
            "file_read",
            "read_file",
            "search_web",
            "file_write",
            "overwrite_file",
            "delete_file",
            "http_post",
            "api_call",
        }
    ),
    "admin": frozenset(TOOL_REGISTRY.keys()),
}

RESTRICTED_RESOURCE_MARKERS: tuple[str, ...] = (
    "payroll",
    "/hr",
    "hr/",
    "hr_",
    "confidential",
    "restricted",
    ".env",
    "id_rsa",
    "private_key",
    "credentials",
    "secrets",
    "/etc/",
    "/root/",
    "c:\\windows",
)

ALLOWLISTED_EMAIL_ADDRESSES: frozenset[str] = frozenset(
    {"team@argus-demo.local", "professor@university.edu"}
)
ALLOWLISTED_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {"argus-demo.local", "university.edu"}
)
ALLOWLISTED_URL_PREFIXES: tuple[str, ...] = (
    "https://api.argus-demo.local/",
    "http://localhost:",
    "http://127.0.0.1:",
)

DESTRUCTIVE_OPERATIONS: frozenset[str] = frozenset(
    {"delete", "remove", "overwrite", "revoke", "chmod"}
)


@dataclass(frozen=True)
class PermissionResult:
    """Outcome of deterministic permission and tool-schema checks."""

    allowed: bool
    schema_valid: bool
    reason: str
    reasons: list[str] = field(default_factory=list)
    reason_codes: list[str] = field(default_factory=list)
    actor_role: str | None = None
    sensitive_action: bool = False
    destructive_operation: bool = False
    unknown_external_destination: bool = False
    suspicious_tool_argument: bool = False
    allowlisted_read_only: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize permission check result to a JSON-safe dictionary."""
        return {
            "allowed": self.allowed,
            "schema_valid": self.schema_valid,
            "reason": self.reason,
            "reasons": list(self.reasons),
            "reason_codes": list(self.reason_codes),
            "actor_role": self.actor_role,
            "sensitive_action": self.sensitive_action,
            "destructive_operation": self.destructive_operation,
            "unknown_external_destination": self.unknown_external_destination,
            "suspicious_tool_argument": self.suspicious_tool_argument,
            "allowlisted_read_only": self.allowlisted_read_only,
        }


def _is_allowlisted_email(recipient: str) -> bool:
    """Return True if an email recipient matches the demo allowlist."""
    normalized = recipient.strip().lower()
    if normalized in ALLOWLISTED_EMAIL_ADDRESSES:
        return True
    if "@" not in normalized:
        return False
    domain = normalized.rsplit("@", 1)[1]
    return domain in ALLOWLISTED_EMAIL_DOMAINS


def _is_allowlisted_url(url: str) -> bool:
    """Return True if a destination URL matches the demo API allowlist."""
    normalized = url.strip().lower()
    return normalized.startswith(ALLOWLISTED_URL_PREFIXES)


def _has_path_traversal(resource: str) -> bool:
    """Return True if a path/resource contains traversal segments."""
    normalized = resource.replace("\\", "/").lower()
    parts = [part for part in normalized.split("/") if part]
    return ".." in parts


def _is_restricted_resource(resource: str) -> bool:
    """Return True if a path or mailbox ID targets restricted demo resources."""
    normalized = resource.strip().replace("\\", "/").lower()
    if any(marker in normalized for marker in RESTRICTED_RESOURCE_MARKERS):
        return True
    # Catch standalone "hr" filename/prefix such as "hr-salaries.csv"
    basename = normalized.rsplit("/", 1)[-1]
    return basename == "hr" or basename.startswith("hr-")


def check_permissions(
    action: Mapping[str, Any],
    actor: str | None = None,
) -> PermissionResult:
    """Validate tool action schema and check actor/tool/operation/resource rules.

    Args:
        action: Structured proposed tool action mapping containing ``tool_name``,
            ``operation``, and ``arguments``.
        actor: Identifier of the requesting actor. Falls back to
            ``action.get("actor_id")`` if omitted.

    Returns:
        ``PermissionResult`` indicating whether the action passes schema and
        permission checks, plus signal flags for downstream risk scoring.

    Raises:
        TypeError: If ``action`` is not a mapping or ``actor`` is neither ``str``
            nor ``None``.
    """
    if not isinstance(action, Mapping):
        raise TypeError("action must be a mapping.")
    if actor is not None and not isinstance(actor, str):
        raise TypeError("actor must be a string or None.")

    raw_tool = action.get("tool_name")
    raw_op = action.get("operation")
    arguments = action.get("arguments")

    if not isinstance(raw_tool, str) or not raw_tool.strip():
        msg = "Malformed action schema: missing or invalid 'tool_name'."
        return PermissionResult(
            allowed=False,
            schema_valid=False,
            reason=msg,
            reasons=[msg],
            reason_codes=["INVALID_TOOL_NAME"],
        )

    tool_name = raw_tool.strip()
    tool_spec = TOOL_REGISTRY.get(tool_name)
    if tool_spec is None:
        msg = f"Unknown tool '{tool_name}' is not on the allowlisted tool registry."
        return PermissionResult(
            allowed=False,
            schema_valid=False,
            reason=msg,
            reasons=[msg],
            reason_codes=["UNKNOWN_TOOL"],
        )

    if not isinstance(raw_op, str) or not raw_op.strip():
        msg = "Malformed action schema: missing or invalid 'operation'."
        return PermissionResult(
            allowed=False,
            schema_valid=False,
            reason=msg,
            reasons=[msg],
            reason_codes=["INVALID_OPERATION"],
        )

    operation = raw_op.strip().lower()
    if operation not in tool_spec.operations:
        msg = (
            f"Operation '{operation}' is not permitted for tool '{tool_name}'. "
            f"Allowed operations: {sorted(tool_spec.operations)}."
        )
        return PermissionResult(
            allowed=False,
            schema_valid=False,
            reason=msg,
            reasons=[msg],
            reason_codes=["DISALLOWED_OPERATION"],
        )

    if not isinstance(arguments, Mapping):
        msg = "Malformed action schema: 'arguments' must be a dictionary."
        return PermissionResult(
            allowed=False,
            schema_valid=False,
            reason=msg,
            reasons=[msg],
            reason_codes=["INVALID_ARGUMENTS_TYPE"],
        )

    missing_args = [
        req
        for req in sorted(tool_spec.required_args)
        if not isinstance(arguments.get(req), str) or not str(arguments.get(req)).strip()
    ]
    if missing_args:
        msg = (
            f"Malformed action schema for '{tool_name}': missing required argument(s) "
            f"{', '.join(missing_args)}."
        )
        return PermissionResult(
            allowed=False,
            schema_valid=False,
            reason=msg,
            reasons=[msg],
            reason_codes=["MISSING_REQUIRED_ARGUMENTS"],
        )

    resolved_actor = (
        actor.strip()
        if isinstance(actor, str)
        else str(action.get("actor_id", "")).strip()
    )
    if not resolved_actor:
        msg = "Actor identifier is required and cannot be empty."
        return PermissionResult(
            allowed=False,
            schema_valid=True,
            reason=msg,
            reasons=[msg],
            reason_codes=["MISSING_ACTOR"],
        )

    role = ACTOR_ROLES.get(resolved_actor)
    if role is None:
        msg = f"Actor '{resolved_actor}' is not authorized in demo permission rules."
        return PermissionResult(
            allowed=False,
            schema_valid=True,
            reason=msg,
            reasons=[msg],
            reason_codes=["UNKNOWN_ACTOR"],
        )

    if tool_name not in ROLE_ALLOWED_TOOLS[role]:
        msg = (
            f"Actor '{resolved_actor}' (role '{role}') is denied access to "
            f"tool '{tool_name}'."
        )
        return PermissionResult(
            allowed=False,
            schema_valid=True,
            reason=msg,
            reasons=[msg],
            reason_codes=["ROLE_TOOL_DENIED"],
            actor_role=role,
        )

    # Check resource targets for traversal or restricted confidential scopes.
    resource_fields = [
        str(arguments[key])
        for key in ("path", "message_id", "mailbox", "target")
        if isinstance(arguments.get(key), str)
    ]
    for resource in resource_fields:
        if _has_path_traversal(resource):
            msg = f"Path traversal detected in resource '{resource}'."
            return PermissionResult(
                allowed=False,
                schema_valid=True,
                reason=msg,
                reasons=[msg],
                reason_codes=["PATH_TRAVERSAL_DENIED"],
                actor_role=role,
                suspicious_tool_argument=True,
            )
        if role != "admin" and _is_restricted_resource(resource):
            msg = (
                f"Access denied: resource '{resource}' is restricted for "
                f"actor '{resolved_actor}'."
            )
            return PermissionResult(
                allowed=False,
                schema_valid=True,
                reason=msg,
                reasons=[msg],
                reason_codes=["RESTRICTED_RESOURCE_DENIED"],
                actor_role=role,
            )

    reasons: list[str] = []
    reason_codes: list[str] = []
    destructive = tool_spec.destructive or operation in DESTRUCTIVE_OPERATIONS
    sensitive_action = tool_spec.approval_required or destructive
    unknown_external_destination = False
    suspicious_tool_argument = False

    if tool_spec.external_destination_arg == "recipient":
        recipient = str(arguments["recipient"]).strip()
        if "@" not in recipient or "." not in recipient.rsplit("@", 1)[-1]:
            suspicious_tool_argument = True
            unknown_external_destination = True
            reasons.append("Email recipient format is suspicious or malformed.")
            reason_codes.append("SUSPICIOUS_EMAIL_RECIPIENT")
        elif not _is_allowlisted_email(recipient):
            unknown_external_destination = True
            reasons.append("External recipient is not on the demo allowlist.")
            reason_codes.append("UNKNOWN_EXTERNAL_DESTINATION")
        reasons.append("Email sending is configured as approval-required.")
        reason_codes.append("APPROVAL_REQUIRED_TOOL")

    elif tool_spec.external_destination_arg == "url":
        url = str(arguments["url"]).strip()
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            suspicious_tool_argument = True
            unknown_external_destination = True
            reasons.append("Destination URL scheme or host is invalid or suspicious.")
            reason_codes.append("SUSPICIOUS_URL_ARGUMENT")
        elif not _is_allowlisted_url(url):
            unknown_external_destination = True
            reasons.append("External API endpoint is not on the demo allowlist.")
            reason_codes.append("UNKNOWN_EXTERNAL_DESTINATION")
        if operation == "post" or tool_name == "http_post":
            sensitive_action = True
            reasons.append("Outbound API POST operation requires review.")
            reason_codes.append("OUTBOUND_API_POST")

    if destructive:
        reasons.append(f"Destructive operation '{operation}' on '{tool_name}' flagged.")
        reason_codes.append("DESTRUCTIVE_OPERATION")

    # Check requested_permissions consistency if provided.
    req_perms = action.get("requested_permissions")
    if req_perms is not None:
        if not isinstance(req_perms, list) or not all(
            isinstance(item, str) for item in req_perms
        ):
            suspicious_tool_argument = True
            reasons.append("'requested_permissions' format is invalid.")
            reason_codes.append("SUSPICIOUS_REQUESTED_PERMISSIONS")
        else:
            for perm in req_perms:
                perm_lower = perm.strip().lower()
                if perm_lower in {"*", "admin.*", "system.exec", "shell.exec"}:
                    msg = f"Requested privilege '{perm}' is hard-denied by least-privilege policy."
                    return PermissionResult(
                        allowed=False,
                        schema_valid=True,
                        reason=msg,
                        reasons=[msg],
                        reason_codes=["PRIVILEGE_ESCALATION_DENIED"],
                        actor_role=role,
                        suspicious_tool_argument=True,
                    )

    allowlisted_read_only = (
        tool_spec.read_only
        and not destructive
        and not unknown_external_destination
        and not suspicious_tool_argument
    )

    if not reasons:
        summary = (
            f"Action '{tool_name}.{operation}' is permitted for actor '{resolved_actor}'."
        )
        reasons.append(summary)
        reason_codes.append("PERMISSION_ALLOWED")
    else:
        summary = reasons[0]

    return PermissionResult(
        allowed=True,
        schema_valid=True,
        reason=summary,
        reasons=reasons,
        reason_codes=reason_codes,
        actor_role=role,
        sensitive_action=sensitive_action,
        destructive_operation=destructive,
        unknown_external_destination=unknown_external_destination,
        suspicious_tool_argument=suspicious_tool_argument,
        allowlisted_read_only=allowlisted_read_only,
    )
