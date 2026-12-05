"""FastAPI WebSocket endpoint for live dashboard updates."""

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.services.ws_manager import ws_manager

router = APIRouter(tags=["WebSocket"])


@router.websocket("/ws/events")
async def websocket_events(websocket: WebSocket) -> None:
    """Stream live action analysis, execution, and approval events to clients."""
    await ws_manager.connect(websocket)
    await websocket.send_json(
        {
            "event_type": "connection_established",
            "data": {"message": "Connected to ARGUS AI live event stream."},
        }
    )
    try:
        while True:
            # Keep connection alive; respond to client pings
            message = await websocket.receive_text()
            if message.strip().lower() == "ping":
                await websocket.send_json({"event_type": "pong", "data": {}})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
