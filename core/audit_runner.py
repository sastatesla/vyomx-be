import asyncio
import logging
from typing import Dict, Optional
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import async_session_factory
from backend.models.audit import Audit
from backend.models.asset import DiscoveredPage, DiscoveredEndpoint, DiscoveredForm, FormInput
from backend.core.scope import ScopeValidator
from backend.core.crawler import PlaywrightCrawler
from backend.core.event_bus import event_bus
from backend.core.graph_builder import build_attack_surface_graph

logger = logging.getLogger(__name__)

# Active background runners for stop controls
ACTIVE_CRAWLERS: Dict[str, PlaywrightCrawler] = {}


async def run_reconnaissance_background(audit_id: str, allow_local_testing: bool = False) -> None:
    """Asynchronous background runner for reconnaissance (fire-and-forget)."""
    async with async_session_factory() as session:
        audit = await session.get(Audit, audit_id)
        if not audit:
            logger.error(f"Audit {audit_id} not found for background recon.")
            return

        audit.status = "recon_running"
        audit.current_stage = "reconnaissance"
        await session.commit()

        # Build Scope Validator from stored scopes
        authorized_domains = [s.value for s in audit.scopes if s.scope_type == "domain"]
        allow_subs = any(s.include_subdomains for s in audit.scopes)

        scope_val = ScopeValidator(
            target_url=audit.target_url,
            authorized_domains=authorized_domains,
            allow_subdomains=allow_subs,
            allow_local_testing=allow_local_testing,
        )

        async def on_progress(event_type: str, data: dict):
            msg = f"[{event_type.upper()}] "
            if event_type == "page_visiting":
                msg += f"Navigating to {data.get('url')} (depth {data.get('depth')})"
            elif event_type == "page_discovered":
                msg += f"Mapped page: {data.get('url')} - Title: '{data.get('title')}'"
            elif event_type == "endpoint_discovered":
                msg += f"Discovered API: {data.get('method')} {data.get('url')}"
            await event_bus.broadcast(audit_id, event_type, msg, data)

        crawler = PlaywrightCrawler(
            scope_validator=scope_val,
            max_depth=3,
            max_pages=audit.max_requests,
            on_progress=on_progress,
            auth_headers=audit.auth_headers,
            auth_cookies=audit.auth_cookies,
        )
        ACTIVE_CRAWLERS[audit_id] = crawler

        await event_bus.broadcast(
            audit_id,
            "recon_started",
            f"Reconnaissance crawler started for {audit.target_url}",
            {"target": audit.target_url},
        )

    # Execute crawl outside the session context to prevent long locks
    try:
        result = await crawler.crawl(audit.target_url)

        # Persist results
        async with async_session_factory() as session:
            audit = await session.get(Audit, audit_id)
            if not audit:
                return

            if crawler.stop_requested:
                audit.status = "stopped"
                audit.current_stage = "stopped"
                await event_bus.broadcast(
                    audit_id,
                    "audit_stopped",
                    "Audit execution was stopped by operator.",
                )
            else:
                audit.status = "recon_completed"
                audit.current_stage = "attack_surface_review"

            # Track legitimate page navigation and API discovery requests (not static subresources)
            audit.requests_made += result.pages_crawled + len(result.endpoints)

            # Insert Pages & Forms
            for p_data in result.pages:
                page = DiscoveredPage(
                    audit_id=audit_id,
                    url=p_data["url"],
                    status_code=p_data["status_code"],
                    title=p_data["title"],
                    depth=p_data["depth"],
                    is_login_page=p_data["is_login_page"],
                    is_admin_page=p_data["is_admin_page"],
                    has_forms=p_data["has_forms"],
                )
                session.add(page)
                await session.flush()

                # Add forms belonging to this page
                for f_data in p_data.get("forms", []):
                    form = DiscoveredForm(
                        page_id=page.id,
                        action=f_data["action"],
                        method=f_data["method"],
                        enctype=f_data["enctype"],
                        has_file_upload=f_data["has_file_upload"],
                    )
                    session.add(form)
                    await session.flush()

                    for i_data in f_data.get("inputs", []):
                        inp = FormInput(
                            form_id=form.id,
                            name=i_data["name"],
                            input_type=i_data["type"],
                            value=i_data.get("value"),
                            is_required=i_data.get("required", False),
                        )
                        session.add(inp)

            # Insert Endpoints
            for ep_data in result.endpoints:
                endpoint = DiscoveredEndpoint(
                    audit_id=audit_id,
                    url=ep_data["url"],
                    method=ep_data["method"],
                    endpoint_type=ep_data["endpoint_type"],
                    status_code=ep_data["status_code"],
                    content_type=ep_data["content_type"],
                    requires_auth=ep_data["requires_auth"],
                )
                session.add(endpoint)

            await session.commit()

            # Generate Attack Surface Graph
            graph_stats = await build_attack_surface_graph(audit_id, session)

            if not crawler.stop_requested:
                await event_bus.broadcast(
                    audit_id,
                    "recon_completed",
                    f"Reconnaissance completed: {len(result.pages)} pages, {len(result.endpoints)} endpoints, {graph_stats['nodes_count']} graph nodes.",
                    {
                        "pages": len(result.pages),
                        "endpoints": len(result.endpoints),
                        "graph_nodes": graph_stats["nodes_count"],
                        "graph_edges": graph_stats["edges_count"],
                    },
                )

    except Exception as e:
        logger.exception(f"Error during background recon for audit {audit_id}: {e}")
        async with async_session_factory() as session:
            audit = await session.get(Audit, audit_id)
            if audit:
                audit.status = "error"
                audit.error_message = str(e)
                await session.commit()
                await event_bus.broadcast(
                    audit_id,
                    "audit_error",
                    f"Audit encountered an error: {str(e)}",
                    {"error": str(e)},
                )
    finally:
        ACTIVE_CRAWLERS.pop(audit_id, None)


def stop_audit_execution(audit_id: str) -> bool:
    """Request active background crawler/tester to halt."""
    crawler = ACTIVE_CRAWLERS.get(audit_id)
    if crawler:
        crawler.request_stop()
        return True
    return False
