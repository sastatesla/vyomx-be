from collections.abc import AsyncGenerator
from typing import Any

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from backend.config import settings

_is_sqlite = settings.DATABASE_URL.startswith("sqlite")
_engine_kwargs: dict[str, Any] = {"echo": settings.DEBUG}
if _is_sqlite:
    _engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    _engine_kwargs["pool_pre_ping"] = True
    _engine_kwargs["pool_size"] = 10
    _engine_kwargs["max_overflow"] = 20

engine: AsyncEngine = create_async_engine(settings.DATABASE_URL, **_engine_kwargs)

async_session_factory = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """Dependency injection yield for FastAPI routes."""
    async with async_session_factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


async def init_db() -> None:
    """Initialize database tables (and SQLite WAL/PRAGMA when running on SQLite)."""
    from backend.models.base import Base
    import backend.models  # noqa: F401

    async with engine.begin() as conn:
        if _is_sqlite:
            await conn.exec_driver_sql("PRAGMA journal_mode=WAL;")
            await conn.exec_driver_sql("PRAGMA synchronous=NORMAL;")

        await conn.run_sync(Base.metadata.create_all)

        if _is_sqlite:
            try:
                res = await conn.exec_driver_sql("PRAGMA table_info(audits);")
                columns = [row[1] for row in res.fetchall()]
                if "auth_headers" not in columns:
                    await conn.exec_driver_sql("ALTER TABLE audits ADD COLUMN auth_headers TEXT;")
                if "auth_cookies" not in columns:
                    await conn.exec_driver_sql("ALTER TABLE audits ADD COLUMN auth_cookies TEXT;")
                if "auth_headers_secondary" not in columns:
                    await conn.exec_driver_sql("ALTER TABLE audits ADD COLUMN auth_headers_secondary TEXT;")
            except Exception:
                pass
