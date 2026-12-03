"""ARQ distributed worker and task enqueue helpers with in-process fallback."""

import logging
from typing import Any, Dict, List

from fastapi import BackgroundTasks

from backend.agents.state import TestPlan
from backend.config import settings
from backend.core.audit_runner import run_reconnaissance_background
from backend.core.execution import execute_test_plans_background

logger = logging.getLogger(__name__)

try:
    from arq import create_pool
    from arq.connections import RedisSettings
except ImportError:  # pragma: no cover - optional when arq is not installed
    create_pool = None  # type: ignore[assignment]
    RedisSettings = None  # type: ignore[assignment]


async def run_recon_job(ctx: Dict[str, Any], audit_id: str, allow_local_testing: bool = False) -> None:
    """ARQ worker entrypoint for reconnaissance."""
    await run_reconnaissance_background(audit_id, allow_local_testing)


async def run_testing_job(
    ctx: Dict[str, Any],
    audit_id: str,
    plans_data: List[Dict[str, Any]],
    allow_local_testing: bool = False,
) -> None:
    """ARQ worker entrypoint for security test execution."""
    plans = [TestPlan(**p) for p in plans_data]
    await execute_test_plans_background(audit_id, plans, allow_local_testing)


async def _get_arq_pool() -> Any:
    if not settings.REDIS_URL or create_pool is None or RedisSettings is None:
        return None
    try:
        return await create_pool(RedisSettings.from_dsn(settings.REDIS_URL))
    except Exception as exc:
        logger.warning("Could not connect to ARQ Redis pool (%s); using in-process fallback.", exc)
        return None


async def enqueue_recon_task(
    background_tasks: BackgroundTasks,
    audit_id: str,
    allow_local_testing: bool = False,
) -> str:
    """Enqueue reconnaissance to ARQ worker when Redis is configured, else run in BackgroundTasks."""
    pool = await _get_arq_pool()
    if pool is not None:
        try:
            await pool.enqueue_job("run_recon_job", audit_id, allow_local_testing)
            return "arq"
        finally:
            await pool.close()

    background_tasks.add_task(run_reconnaissance_background, audit_id, allow_local_testing)
    return "in_process"


async def enqueue_testing_task(
    background_tasks: BackgroundTasks,
    audit_id: str,
    plans: List[TestPlan],
    allow_local_testing: bool = False,
) -> str:
    """Enqueue test execution to ARQ worker when Redis is configured, else run in BackgroundTasks."""
    pool = await _get_arq_pool()
    if pool is not None:
        try:
            serialized = [p.model_dump() for p in plans]
            await pool.enqueue_job("run_testing_job", audit_id, serialized, allow_local_testing)
            return "arq"
        finally:
            await pool.close()

    background_tasks.add_task(execute_test_plans_background, audit_id, plans, allow_local_testing)
    return "in_process"


class WorkerSettings:
    """ARQ WorkerSettings for `arq backend.worker.WorkerSettings`."""

    functions = [run_recon_job, run_testing_job]
    redis_settings = (
        RedisSettings.from_dsn(settings.REDIS_URL)
        if (settings.REDIS_URL and RedisSettings is not None)
        else (RedisSettings() if RedisSettings is not None else None)
    )
    max_jobs = 10
    job_timeout = 3600
