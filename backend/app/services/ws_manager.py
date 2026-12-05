"""WebSocket broadcast manager for ARGUS AI live dashboard events."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from datetime import datetime, timezone
import logging
from typing import Any

from fastapi import WebSocket

from app.utils.redaction import redact_sensitive_dict

logger = logging.getLogger(__name__)


class WebSocketManager:
    """Tracks connected dashboard WebSocket clients and broadcasts redacted JSON events."""

    def __init__(self) -> None:
        self._connections: list[WebSocket] = []
        self._loop: asyncio.AbstractEventLoop | None = None

    @property
    def connection_count(self) -> int:
        return len(self._connections)

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        if websocket not in self._connections:
            self._connections.append(websocket)
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            pass

    def disconnect(self, websocket: WebSocket) -> None:
        self._connections = [ws for ws in self._connections if ws is not websocket]

    async def broadcast(
        self,
        event_type: str,
        data: Mapping[str, Any] | None = None,
    ) -> int:
        """Broadcast a structured JSON event to all connected WebSocket clients."""
        safe_data = redact_sensitive_dict(dict(data or {}))
        payload = {
            "event_type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": safe_data,
        }
        delivered = 0
        for client in list(self._connections):
            try:
                await client.send_json(payload)
                delivered += 1
            except Exception:
                self.disconnect(client)
        return delivered

    def broadcast_sync(
        self,
        event_type: str,
        data: Mapping[str, Any] | None = None,
    ) -> None:
        """Best-effort broadcast callable from synchronous FastAPI endpoints."""
        if not self._connections or self._loop is None or self._loop.is_closed():
            return
        try:
            asyncio.run_coroutine_threadsafe(
                self.broadcast(event_type, data),
                self._loop,
            )
        except Exception as exc:  # pragma: no cover - defensive logging only
            logger.debug("WebSocket sync broadcast skipped: %s", exc)


ws_manager = WebSocketManager()
