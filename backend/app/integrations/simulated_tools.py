"""Controlled, safe in-memory simulated tool adapters for ARGUS AI Backend.

IMPORTANT:
- Performs NO real email sending, NO real filesystem I/O, and NO real external HTTP calls.
- Must ONLY be invoked by `app.services.action_service.execute_action` after
  security decision and human approval checks have passed.
"""

from datetime import datetime, timezone
from typing import Any


def _simulate_email_tool(tool_name: str, operation: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if tool_name == "read_email":
        message_id = arguments.get("message_id", "msg-sim-001")
        return {
            "category": "email",
            "tool_name": tool_name,
            "operation": operation,
            "mode": "simulated",
            "status": "completed",
            "output": {
                "message_id": message_id,
                "subject": f"[SIMULATED] Subject for {message_id}",
                "sender": "notifications@argus-demo.local",
                "preview": "Simulated email body content (no real mailbox accessed).",
            },
        }

    recipient = arguments.get("recipient", "team@argus-demo.local")
    subject = arguments.get("subject", "(no subject)")
    return {
        "category": "email",
        "tool_name": tool_name,
        "operation": operation,
        "mode": "simulated",
        "status": "completed",
        "output": {
            "delivery_id": "sim-mail-001",
            "recipient": recipient,
            "subject": subject,
            "delivered": True,
            "note": "Simulated email dispatch only; no real SMTP connection made.",
        },
    }


def _simulate_file_tool(tool_name: str, operation: str, arguments: dict[str, Any]) -> dict[str, Any]:
    path = arguments.get("path", "/simulated/unknown")
    if tool_name in {"read_file", "file_read"}:
        return {
            "category": "file",
            "tool_name": tool_name,
            "operation": operation,
            "mode": "simulated",
            "status": "completed",
            "output": {
                "path": path,
                "bytes_read": 128,
                "preview": f"[SIMULATED] Contents of {path}",
            },
        }

    if tool_name == "delete_file":
        return {
            "category": "file",
            "tool_name": tool_name,
            "operation": operation,
            "mode": "simulated",
            "status": "completed",
            "output": {
                "path": path,
                "deleted": True,
                "note": "Simulated delete only; host filesystem untouched.",
            },
        }

    content = str(arguments.get("content", ""))
    return {
        "category": "file",
        "tool_name": tool_name,
        "operation": operation,
        "mode": "simulated",
        "status": "completed",
        "output": {
            "path": path,
            "bytes_written": len(content.encode("utf-8")),
            "note": "Simulated write/overwrite only; host filesystem untouched.",
        },
    }


def _simulate_api_tool(tool_name: str, operation: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if tool_name == "search_web":
        query = arguments.get("query", "")
        return {
            "category": "api",
            "tool_name": tool_name,
            "operation": operation,
            "mode": "simulated",
            "status": "completed",
            "output": {
                "query": query,
                "results": [
                    {
                        "title": f"[SIMULATED] Search result for: {query[:60]}",
                        "url": "https://docs.argus-demo.local/simulated-result",
                    }
                ],
                "note": "Simulated web search; no external network call made.",
            },
        }

    url = arguments.get("url", "https://api.argus-demo.local/mock")
    return {
        "category": "api",
        "tool_name": tool_name,
        "operation": operation,
        "mode": "simulated",
        "status": "completed",
        "output": {
            "url": url,
            "http_status": 200,
            "response_body": {"ok": True, "simulated": True},
            "note": "Simulated API request; no external HTTP call made.",
        },
    }


def execute_simulated_tool(
    *,
    tool_name: str | None,
    action_type: str,
    arguments: dict[str, Any],
    context: dict[str, Any],
) -> dict[str, Any]:
    """Dispatch an authorized action to the appropriate safe simulated adapter."""
    resolved_tool = (tool_name or action_type or "generic").strip()
    operation = str(context.get("operation") or action_type or "execute").strip()
    executed_at = datetime.now(timezone.utc).isoformat()

    if resolved_tool in {"read_email", "send_email"}:
        result = _simulate_email_tool(resolved_tool, operation, arguments)
    elif resolved_tool in {"read_file", "file_read", "file_write", "overwrite_file", "delete_file"}:
        result = _simulate_file_tool(resolved_tool, operation, arguments)
    elif resolved_tool in {"search_web", "http_post", "api_call"}:
        result = _simulate_api_tool(resolved_tool, operation, arguments)
    else:
        result = {
            "category": "general",
            "tool_name": resolved_tool,
            "operation": operation,
            "mode": "simulated",
            "status": "completed",
            "output": {"note": f"Simulated execution completed for '{resolved_tool}'."},
        }

    result["executed_at"] = executed_at
    return result
