from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from backend.config import settings
from backend.database import init_db
from backend.api import (
    audits_router,
    assets_router,
    graph_router,
    websocket_router,
    reports_router,
    auth_router,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan context manager for startup and shutdown."""
    # STARTUP
    await init_db()
    yield
    # SHUTDOWN


def create_app() -> FastAPI:
    """FastAPI application factory."""
    app = FastAPI(
        title=settings.APP_NAME,
        version="0.1.0",
        description="Autonomous Penetration Testing Platform API",
        lifespan=lifespan,
    )

    # Secure CORS Configuration
    origins = (
        [o.strip() for o in settings.ALLOWED_ORIGINS.split(",") if o.strip()]
        if settings.ALLOWED_ORIGINS
        else ["http://localhost:5173", "http://localhost:8000"]
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Accept"],
    )

    # Mount routers
    app.include_router(auth_router)
    app.include_router(audits_router)
    app.include_router(assets_router)
    app.include_router(graph_router)
    app.include_router(websocket_router)
    app.include_router(reports_router)

    @app.get("/api/health")
    async def health_check():
        return {
            "status": "healthy",
            "app": settings.APP_NAME,
            "version": "0.1.0",
        }

    # Serve built React CLI frontend if available
    frontend_dist = Path(__file__).resolve().parent.parent / "frontend" / "dist"
    if frontend_dist.exists():
        app.mount("/", StaticFiles(directory=str(frontend_dist), html=True), name="frontend")

    return app


app = create_app()
