"""Distributed-ready Pub/Sub event broadcaster for streaming live audit logs over WebSockets."""

import asyncio
import json
import logging
import time
from typing import Any, Dict, Set

from fastapi import WebSocket

from backend.config import settings

logger = logging.getLogger(__name__)

try:
    import redis.asyncio as aioredis
except ImportError:  # pragma: no cover - optional when redis is not installed
    aioredis = None  # type: ignore[assignment]


class AuditEventBus:
    """Pub/Sub event broadcaster with optional Redis backend for multi-instance scaling."""

    def __init__(self) -> None:
        self._active_connections: Dict[str, Set[WebSocket]] = {}
        self._history: Dict[str, list[dict[str, Any]]] = {}
        self._redis_client: Any = None
        self._subscriber_tasks: Dict[str, asyncio.Task[None]] = {}

    def _get_redis(self) -> Any:
        if self._redis_client is None and settings.REDIS_URL and aioredis is not None:
            self._redis_client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        return self._redis_client

    async def _ensure_redis_subscriber(self, audit_id: str) -> None:
        redis_client = self._get_redis()
        if redis_client is None or audit_id in self._subscriber_tasks:
            return

        async def _listen() -> None:
            pubsub = redis_client.pubsub()
            channel = f"audit_events:{audit_id}"
            await pubsub.subscribe(channel)
            try:
                async for msg in pubsub.listen():
                    if msg.get("type") == "message":
                        await self._deliver_local(audit_id, msg["data"])
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                logger.warning("Redis Pub/Sub listener error for %s: %s", audit_id, exc)
            finally:
                try:
                    await pubsub.unsubscribe(channel)
                    await pubsub.close()
                except Exception:
                    pass

        self._subscriber_tasks[audit_id] = asyncio.create_task(_listen())

    async def _deliver_local(self, audit_id: str, payload: str) -> None:
        connections = self._active_connections.get(audit_id, set()).copy()
        for ws in connections:
            try:
                await ws.send_text(payload)
            except Exception:
                self.disconnect(audit_id, ws)

    async def connect(self, audit_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        if audit_id not in self._active_connections:
            self._active_connections[audit_id] = set()
            self._history[audit_id] = []
        self._active_connections[audit_id].add(websocket)

        await self._ensure_redis_subscriber(audit_id)

        for event in self._history.get(audit_id, [])[-30:]:
            try:
                await websocket.send_text(json.dumps(event))
            except Exception:
                pass

    def disconnect(self, audit_id: str, websocket: WebSocket) -> None:
        if audit_id in self._active_connections:
            self._active_connections[audit_id].discard(websocket)
            if not self._active_connections[audit_id]:
                del self._active_connections[audit_id]
                task = self._subscriber_tasks.pop(audit_id, None)
                if task and not task.done():
                    task.cancel()

    async def broadcast(
        self,
        audit_id: str,
        event_type: str,
        message: str,
        data: dict[str, Any] | None = None,
    ) -> None:
        event = {
            "audit_id": audit_id,
            "type": event_type,
            "message": message,
            "data": data or {},
            "timestamp": time.time(),
        }

        if audit_id not in self._history:
            self._history[audit_id] = []
        self._history[audit_id].append(event)
        if len(self._history[audit_id]) > 200:
            self._history[audit_id] = self._history[audit_id][-200:]

        payload = json.dumps(event)
        redis_client = self._get_redis()
        if redis_client is not None:
            try:
                await redis_client.publish(f"audit_events:{audit_id}", payload)
                return
            except Exception as exc:
                logger.warning("Redis publish failed; falling back to local broadcast: %s", exc)

        await self._deliver_local(audit_id, payload)


event_bus = AuditEventBus()
