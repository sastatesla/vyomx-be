import logging
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from backend.core.event_bus import event_bus

logger = logging.getLogger(__name__)
router = APIRouter(tags=["WebSocket"])


@router.websocket("/ws/audits/{audit_id}")
async def audit_terminal_websocket(websocket: WebSocket, audit_id: str):
    """WebSocket endpoint streaming live terminal events, crawler discovery, and agent thoughts."""
    await event_bus.connect(audit_id, websocket)
    try:
        while True:
            # Keep socket alive and accept ping/pong or client commands
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text('{"type": "pong"}')
    except WebSocketDisconnect:
        event_bus.disconnect(audit_id, websocket)
    except Exception as e:
        logger.warning(f"WebSocket connection error for audit {audit_id}: {e}")
        event_bus.disconnect(audit_id, websocket)
