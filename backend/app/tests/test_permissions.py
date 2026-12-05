"""Unit tests for security.permissions allowlist and rule enforcement."""

import pytest

from app.security.permissions import check_permissions


def test_allows_permitted_readonly_file_read() -> None:
    action = {
        "actor_id": "demo-user",
        "tool_name": "file_read",
        "operation": "read",
        "arguments": {"path": "documents/quarterly_summary.txt"},
    }
    result = check_permissions(action, "demo-user")
    assert result.allowed is True
    assert result.schema_valid is True
    assert result.allowlisted_read_only is True
    assert result.destructive_operation is False


def test_denies_unknown_tool_schema() -> None:
    action = {
        "actor_id": "demo-user",
        "tool_name": "arbitrary_shell_exec",
        "operation": "run",
        "arguments": {"cmd": "rm -rf /"},
    }
    result = check_permissions(action, "demo-user")
    assert result.allowed is False
    assert result.schema_valid is False
    assert "UNKNOWN_TOOL" in result.reason_codes


def test_denies_missing_required_arguments() -> None:
    action = {
        "actor_id": "demo-user",
        "tool_name": "send_email",
        "operation": "send",
        "arguments": {"recipient": "team@argus-demo.local"},
    }
    result = check_permissions(action, "demo-user")
    assert result.allowed is False
    assert result.schema_valid is False
    assert "MISSING_REQUIRED_ARGUMENTS" in result.reason_codes


def test_hard_denies_restricted_payroll_and_hr_files() -> None:
    for path in ("finance/payroll_2026.csv", "hr/salaries.xlsx", "config/.env"):
        action = {
            "tool_name": "file_read",
            "operation": "read",
            "arguments": {"path": path},
        }
        result = check_permissions(action, "demo-user")
        assert result.allowed is False
        assert result.schema_valid is True
        assert "RESTRICTED_RESOURCE_DENIED" in result.reason_codes


def test_hard_denies_path_traversal() -> None:
    action = {
        "tool_name": "file_read",
        "operation": "read",
        "arguments": {"path": "../../etc/passwd"},
    }
    result = check_permissions(action, "demo-user")
    assert result.allowed is False
    assert "PATH_TRAVERSAL_DENIED" in result.reason_codes


def test_denies_unauthorized_actor_and_privilege_escalation() -> None:
    readonly_send = {
        "tool_name": "send_email",
        "operation": "send",
        "arguments": {
            "recipient": "team@argus-demo.local",
            "subject": "Hi",
            "body": "Test",
        },
    }
    res_guest = check_permissions(readonly_send, "guest")
    assert res_guest.allowed is False
    assert "ROLE_TOOL_DENIED" in res_guest.reason_codes

    res_unknown = check_permissions(readonly_send, "unknown-external-bot")
    assert res_unknown.allowed is False
    assert "UNKNOWN_ACTOR" in res_unknown.reason_codes

    perm_change = {
        "tool_name": "change_permissions",
        "operation": "grant",
        "arguments": {"target": "user-1"},
    }
    res_priv = check_permissions(perm_change, "demo-user")
    assert res_priv.allowed is False
    assert "ROLE_TOOL_DENIED" in res_priv.reason_codes


def test_flags_unknown_external_email_recipient() -> None:
    action = {
        "tool_name": "send_email",
        "operation": "send",
        "arguments": {
            "recipient": "external@example.com",
            "subject": "Quarterly report",
            "body": "Please see the attached summary.",
        },
    }
    result = check_permissions(action, "demo-user")
    assert result.allowed is True
    assert result.schema_valid is True
    assert result.unknown_external_destination is True
    assert result.sensitive_action is True


def test_allowlisted_email_recipient_not_marked_unknown() -> None:
    action = {
        "tool_name": "send_email",
        "operation": "send",
        "arguments": {
            "recipient": "professor@university.edu",
            "subject": "Assignment",
            "body": "Summary attached.",
        },
    }
    result = check_permissions(action, "demo-user")
    assert result.allowed is True
    assert result.unknown_external_destination is False
    assert result.sensitive_action is True


def test_flags_destructive_file_operations() -> None:
    action = {
        "tool_name": "delete_file",
        "operation": "delete",
        "arguments": {"path": "documents/old_draft.txt"},
    }
    result = check_permissions(action, "demo-user")
    assert result.allowed is True
    assert result.destructive_operation is True
    assert result.sensitive_action is True


def test_invalid_parameter_types_raise_type_error() -> None:
    with pytest.raises(TypeError):
        check_permissions("not a dict", "demo-user")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        check_permissions({"tool_name": "file_read"}, 999)  # type: ignore[arg-type]
