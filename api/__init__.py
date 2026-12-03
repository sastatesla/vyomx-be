from backend.api.audits import router as audits_router
from backend.api.assets import router as assets_router
from backend.api.graph import router as graph_router
from backend.api.websocket import router as websocket_router
from backend.api.reports import router as reports_router
from backend.api.auth import router as auth_router

__all__ = [
    "audits_router",
    "assets_router",
    "graph_router",
    "websocket_router",
    "reports_router",
    "auth_router",
]
