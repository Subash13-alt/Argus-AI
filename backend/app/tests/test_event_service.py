"""Unit tests for services.event_service WebSocket broadcasting and redaction."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import FastAPI, WebSocket
from fastapi.testclient import TestClient

from app.services.event_service import EventService, SecurityEventType


class _HealthyWebSocket:
    """Async WebSocket client test double."""

    def __init__(self) -> None:
        self.accepted = False
        self.received: list[dict[str, Any]] = []

    async def accept(self) -> None:
        self.accepted = True

    async def send_json(self, data: Any, mode: str = "text") -> None:
        self.received.append(data)


class _BrokenWebSocket:
    """Async WebSocket test double that fails after initial connect."""

    def __init__(self) -> None:
        self.accepted = False

    async def accept(self) -> None:
        self.accepted = True

    async def send_json(self, data: Any, mode: str = "text") -> None:
        raise RuntimeError("Client disconnected unexpectedly")


def test_websocket_client_connection_with_fastapi_testclient() -> None:
    app = FastAPI()
    service = EventService()

    @app.websocket("/ws/security-events")
    async def ws_endpoint(websocket: WebSocket) -> None:
        await service.connect(websocket)
        await service.publish_event(
            SecurityEventType.ACTION_RECEIVED,
            action_id="act_ws_001",
            actor_id="demo-user",
            tool_name="read_file",
            operation="read",
            message="WebSocket test event.",
        )
        service.disconnect(websocket)

    with TestClient(app) as client:
        with client.websocket_connect("/ws/security-events") as websocket:
            payload = websocket.receive_json()
            assert payload["event_type"] == SecurityEventType.ACTION_RECEIVED.value
            assert payload["action_id"] == "act_ws_001"
            assert payload["actor_id"] == "demo-user"
            assert "timestamp" in payload

    assert service.connection_count == 0


def test_event_broadcasting_all_supported_event_types() -> None:
    service = EventService()
    client = _HealthyWebSocket()

    async def run() -> None:
        await service.connect(client)
        for event_type in SecurityEventType:
            await service.publish_event(
                event_type,
                action_id="act_all_01",
                actor_id="demo-user",
                tool_name="read_file",
                operation="read",
                message=f"Event {event_type.value}",
            )

    asyncio.run(run())

    assert client.accepted is True
    assert len(client.received) == len(SecurityEventType)
    received_types = [item["event_type"] for item in client.received]
    assert received_types == [e.value for e in SecurityEventType]


def test_multiple_client_broadcasting() -> None:
    service = EventService()
    clients = [_HealthyWebSocket(), _HealthyWebSocket(), _HealthyWebSocket()]

    async def run() -> Any:
        for client in clients:
            await service.connect(client)
        return await service.publish_event(
            SecurityEventType.ACTION_ALLOWED,
            action_id="act_multi_01",
            actor_id="demo-user",
            tool_name="search_web",
            operation="search",
            decision="ALLOW",
            risk_score=0,
            risk_level="LOW",
            message="Allowed search_web action.",
        )

    result = asyncio.run(run())
    assert result.delivered_count == 3
    assert result.failed_count == 0
    assert service.connection_count == 3

    for client in clients:
        assert len(client.received) == 1
        assert client.received[0]["event_type"] == SecurityEventType.ACTION_ALLOWED.value
        assert client.received[0]["action_id"] == "act_multi_01"


def test_disconnected_client_does_not_break_other_clients() -> None:
    service = EventService()
    healthy_1 = _HealthyWebSocket()
    broken = _BrokenWebSocket()
    healthy_2 = _HealthyWebSocket()

    async def run() -> tuple[Any, Any]:
        await service.connect(healthy_1)
        await service.connect(broken)
        await service.connect(healthy_2)

        first = await service.publish_event(
            SecurityEventType.THREAT_DETECTED,
            action_id="act_disc_01",
            message="Threat detected.",
        )
        second = await service.publish_event(
            SecurityEventType.ACTION_BLOCKED,
            action_id="act_disc_01",
            decision="BLOCK",
            message="Action blocked.",
        )
        return first, second

    first_res, second_res = asyncio.run(run())

    assert first_res.delivered_count == 2
    assert first_res.failed_count == 1
    assert service.connection_count == 2

    # Second broadcast goes cleanly to the 2 remaining clients with 0 failures
    assert second_res.delivered_count == 2
    assert second_res.failed_count == 0
    assert len(healthy_1.received) == 2
    assert len(healthy_2.received) == 2


def test_sensitive_information_redacted_in_events() -> None:
    service = EventService()
    client = _HealthyWebSocket()

    raw_api_key = "sk-proj-VerySecretKeyMaterial987654321"
    raw_password = "MyVaultPassword!2026"
    raw_token = "tok_live_secret_token_xyz123456"
    raw_jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    )
    raw_pem = "-----BEGIN RSA PRIVATE KEY-----FAKEPRIVATEKEYBODY-----END RSA PRIVATE KEY-----"

    async def run() -> None:
        await service.connect(client)
        await service.publish_event(
            SecurityEventType.ACTION_BLOCKED,
            action_id="act_redact_01",
            actor_id="demo-user",
            tool_name="http_post",
            operation="post",
            decision="BLOCK",
            risk_score=95,
            risk_level="HIGH",
            message=f"Blocked outbound leak containing {raw_api_key}",
            details={
                "password": raw_password,
                "token": raw_token,
                "jwt": raw_jwt,
                "private_key": raw_pem,
                "nested": {"email": "secret-leak@example.com"},
            },
        )

    asyncio.run(run())

    serialized_ws = json.dumps(client.received[0])
    serialized_history = json.dumps(service.get_recent_events(limit=5))

    for raw in (
        raw_api_key,
        raw_password,
        raw_token,
        raw_jwt,
        "FAKEPRIVATEKEYBODY",
        "secret-leak@example.com",
    ):
        assert raw not in serialized_ws
        assert raw not in serialized_history

    assert "[REDACTED:API_KEY]" in serialized_ws
    assert "[REDACTED:PASSWORD]" in serialized_ws
    assert "[REDACTED:TOKEN]" in serialized_ws
    assert "[REDACTED:JWT]" in serialized_ws
    assert "[REDACTED:PRIVATE_KEY]" in serialized_ws
    assert "[REDACTED:EMAIL]" in serialized_ws
