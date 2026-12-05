"""WebSocket security event publishing service for ARGUS AI (Member 2).

Manages FastAPI WebSocket client connections and broadcasts structured,
sensitive-data-redacted security events to live monitoring dashboards.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Protocol, runtime_checkable
from uuid import uuid4

from fastapi import WebSocket
from pydantic import BaseModel, Field

from app.security.sensitive_data import redact_for_log


class SecurityEventType(str, Enum):
    """Supported live security and execution WebSocket event types."""

    ACTION_RECEIVED = "ACTION_RECEIVED"
    SECURITY_ANALYSIS_STARTED = "SECURITY_ANALYSIS_STARTED"
    THREAT_DETECTED = "THREAT_DETECTED"
    ACTION_ALLOWED = "ACTION_ALLOWED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    ACTION_BLOCKED = "ACTION_BLOCKED"
    TOOL_EXECUTION_COMPLETED = "TOOL_EXECUTION_COMPLETED"
    TOOL_EXECUTION_FAILED = "TOOL_EXECUTION_FAILED"


@runtime_checkable
class WebSocketClient(Protocol):
    """Protocol matching FastAPI WebSocket and compatible async test doubles."""

    async def accept(self) -> None:
        """Accept the incoming WebSocket connection."""

    async def send_json(self, data: Any, mode: str = "text") -> None:
        """Send a JSON-serializable payload to the connected client."""


class SecurityEvent(BaseModel):
    """Structured JSON event payload broadcast to WebSocket subscribers."""

    event_id: str = Field(default_factory=lambda: f"evt_{uuid4().hex[:12]}")
    event_type: SecurityEventType
    action_id: str | None = None
    actor_id: str | None = None
    tool_name: str | None = None
    operation: str | None = None
    decision: str | None = None
    risk_score: int | None = None
    risk_level: str | None = None
    message: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass(frozen=True)
class BroadcastResult:
    """Delivery outcome of publishing a single security event."""

    event: SecurityEvent
    delivered_count: int
    failed_count: int


def _sanitize_text(value: str | None) -> str | None:
    """Redact any sensitive tokens, keys, passwords, or PII from text."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError("Event string fields must be strings or None.")
    redacted = redact_for_log(value)
    return str(redacted)


def _sanitize_details(details: Mapping[str, Any] | None) -> dict[str, Any]:
    """Redact all sensitive values in event details before serialization."""
    if details is None:
        return {}
    if not isinstance(details, Mapping):
        raise TypeError("details must be a mapping or None.")
    redacted = redact_for_log(dict(details))
    if not isinstance(redacted, dict):
        raise TypeError("Redacted details must resolve to a dictionary.")
    return redacted


def build_security_event(
    event_type: SecurityEventType | str,
    *,
    action_id: str | None = None,
    actor_id: str | None = None,
    tool_name: str | None = None,
    operation: str | None = None,
    decision: str | None = None,
    risk_score: int | None = None,
    risk_level: str | None = None,
    message: str = "",
    details: Mapping[str, Any] | None = None,
) -> SecurityEvent:
    """Create a validated, redacted ``SecurityEvent`` ready for broadcast."""
    resolved_type = (
        event_type
        if isinstance(event_type, SecurityEventType)
        else SecurityEventType(str(event_type).strip())
    )
    if not isinstance(message, str):
        raise TypeError("message must be a string.")

    return SecurityEvent(
        event_type=resolved_type,
        action_id=_sanitize_text(action_id),
        actor_id=_sanitize_text(actor_id),
        tool_name=_sanitize_text(tool_name),
        operation=_sanitize_text(operation),
        decision=_sanitize_text(decision),
        risk_score=risk_score,
        risk_level=_sanitize_text(risk_level),
        message=_sanitize_text(message) or "",
        details=_sanitize_details(details),
    )


class WebSocketConnectionManager:
    """Tracks active WebSocket clients and handles resilient JSON broadcasts."""

    def __init__(self, *, max_history: int = 200) -> None:
        if max_history <= 0:
            raise ValueError("max_history must be positive.")
        self._connections: list[WebSocket | WebSocketClient] = []
        self._history: deque[SecurityEvent] = deque(maxlen=max_history)

    @property
    def active_connections(self) -> list[WebSocket | WebSocketClient]:
        """Return a shallow copy of currently registered WebSocket clients."""
        return list(self._connections)

    @property
    def connection_count(self) -> int:
        """Return number of currently connected WebSocket clients."""
        return len(self._connections)

    async def connect(
        self,
        websocket: WebSocket | WebSocketClient,
        *,
        accept: bool = True,
    ) -> None:
        """Accept (if requested) and register a WebSocket client."""
        if accept:
            await websocket.accept()
        if websocket not in self._connections:
            self._connections.append(websocket)

    def disconnect(self, websocket: WebSocket | WebSocketClient) -> None:
        """Remove a WebSocket client safely without raising if already absent."""
        self._connections = [
            client for client in self._connections if client is not websocket
        ]

    async def broadcast_event(self, event: SecurityEvent) -> BroadcastResult:
        """Broadcast a ``SecurityEvent`` to all connected clients.

        Disconnected or failing clients are removed gracefully so one broken
        client never disrupts event delivery to healthy subscribers.
        """
        if not isinstance(event, SecurityEvent):
            raise TypeError("event must be a SecurityEvent instance.")

        # Re-sanitize event fields defensively in case caller constructed manually.
        safe_event = SecurityEvent(
            event_id=event.event_id,
            event_type=event.event_type,
            action_id=_sanitize_text(event.action_id),
            actor_id=_sanitize_text(event.actor_id),
            tool_name=_sanitize_text(event.tool_name),
            operation=_sanitize_text(event.operation),
            decision=_sanitize_text(event.decision),
            risk_score=event.risk_score,
            risk_level=_sanitize_text(event.risk_level),
            message=_sanitize_text(event.message) or "",
            details=_sanitize_details(event.details),
            timestamp=event.timestamp,
        )
        self._history.append(safe_event)

        payload = safe_event.model_dump(mode="json")
        delivered = 0
        failed = 0

        for client in list(self._connections):
            try:
                await client.send_json(payload)
                delivered += 1
            except Exception:
                failed += 1
                self.disconnect(client)

        return BroadcastResult(
            event=safe_event,
            delivered_count=delivered,
            failed_count=failed,
        )

    def get_history(self, *, limit: int = 50) -> list[dict[str, Any]]:
        """Return most recent redacted events (newest first)."""
        if limit <= 0:
            raise ValueError("limit must be positive.")
        items = list(self._history)[-limit:]
        items.reverse()
        return [item.model_dump(mode="json") for item in items]

    def clear(self) -> None:
        """Clear active connections and recorded event history."""
        self._connections.clear()
        self._history.clear()


class EventService:
    """High-level security event publishing facade for ARGUS AI services."""

    def __init__(
        self,
        connection_manager: WebSocketConnectionManager | None = None,
    ) -> None:
        self.manager = connection_manager or WebSocketConnectionManager()

    @property
    def connection_count(self) -> int:
        """Return the number of active WebSocket subscribers."""
        return self.manager.connection_count

    async def connect(
        self,
        websocket: WebSocket | WebSocketClient,
        *,
        accept: bool = True,
    ) -> None:
        """Register a WebSocket subscriber."""
        await self.manager.connect(websocket, accept=accept)

    def disconnect(self, websocket: WebSocket | WebSocketClient) -> None:
        """Unregister a WebSocket subscriber."""
        self.manager.disconnect(websocket)

    async def publish_event(
        self,
        event_type: SecurityEventType | str,
        *,
        action_id: str | None = None,
        actor_id: str | None = None,
        tool_name: str | None = None,
        operation: str | None = None,
        decision: str | None = None,
        risk_score: int | None = None,
        risk_level: str | None = None,
        message: str = "",
        details: Mapping[str, Any] | None = None,
    ) -> BroadcastResult:
        """Construct, redact, and publish a security event to subscribers."""
        event = build_security_event(
            event_type,
            action_id=action_id,
            actor_id=actor_id,
            tool_name=tool_name,
            operation=operation,
            decision=decision,
            risk_score=risk_score,
            risk_level=risk_level,
            message=message,
            details=details,
        )
        return await self.manager.broadcast_event(event)

    def get_recent_events(self, *, limit: int = 50) -> list[dict[str, Any]]:
        """Return recent redacted event payloads (newest first)."""
        return self.manager.get_history(limit=limit)

    def clear(self) -> None:
        """Reset connections and history (useful in tests)."""
        self.manager.clear()


# Shared default EventService instance for gateway and WebSocket endpoints.
event_service = EventService()
