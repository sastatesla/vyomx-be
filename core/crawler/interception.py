"""Network response interception and dynamic entity ID extraction."""

import json
import re
import time
from typing import Any, Awaitable, Callable, Dict, List, Set

from playwright.async_api import Request, Response

from backend.core.deduplication import Deduplicator
from backend.core.network_collector import CapturedExchange

MEDIA_EXTENSIONS = (
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".svg",
    ".docx",
    ".xlsx",
    ".zip",
    ".tar.gz",
)
MEDIA_PATH_HINTS = (
    "/uploads/",
    "/media/",
    "/files/",
    "/documents/",
    "/attachments/",
    "/invoices/",
    "/storage/",
)


def extract_entity_ids(text_or_obj: Any) -> Set[str]:
    """Extract MongoDB ObjectIDs (24-char hex) and UUIDs from strings or JSON objects."""
    ids: Set[str] = set()
    if not text_or_obj:
        return ids
    try:
        s = text_or_obj if isinstance(text_or_obj, str) else json.dumps(text_or_obj)
        for m in re.findall(r"\b[a-f0-9]{24}\b", s, re.IGNORECASE):
            ids.add(m.lower())
        for u in re.findall(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            s,
            re.IGNORECASE,
        ):
            ids.add(u.lower())
    except Exception:
        pass
    return ids


def create_response_handler(
    deduplicator: Deduplicator,
    known_entity_ids: Set[str],
    network_exchanges: List[CapturedExchange],
    endpoints: List[Dict[str, Any]],
    emit_progress: Callable[[str, Dict[str, Any]], Awaitable[None]],
) -> Callable[[Response], Awaitable[None]]:
    """Build an async Playwright response handler that captures API & media exchanges."""

    async def handle_response(response: Response) -> None:
        try:
            req: Request = response.request
            url = req.url
            res_body = None
            try:
                if response.status < 400 and req.resource_type in ("xhr", "fetch", "document"):
                    res_body = await response.text()
            except Exception:
                pass

            req_headers = await req.all_headers()
            res_headers = await response.all_headers()

            exchange = CapturedExchange.create(
                request_id=f"req_{int(time.time() * 1000)}",
                url=url,
                method=req.method,
                resource_type=req.resource_type,
                request_headers=req_headers,
                request_body=req.post_data,
                response_status=response.status,
                response_headers=res_headers,
                response_body=res_body,
                timestamp=time.time(),
            )
            network_exchanges.append(exchange)

            is_media_exchange = (
                req.resource_type in ("image", "media")
                or any(ext in url.lower() for ext in MEDIA_EXTENSIONS)
                or any(p in url.lower() for p in MEDIA_PATH_HINTS)
            )
            if (exchange.is_api_call or is_media_exchange) and deduplicator.is_new_endpoint(req.method, url):
                endpoint_data = {
                    "url": url,
                    "method": req.method,
                    "endpoint_type": (
                        "media"
                        if is_media_exchange
                        else ("graphql" if "graphql" in url.lower() else "rest")
                    ),
                    "status_code": response.status,
                    "content_type": res_headers.get("content-type"),
                    "requires_auth": "authorization" in [h.lower() for h in req_headers.keys()]
                    or "cookie" in [h.lower() for h in req_headers.keys()],
                }
                endpoints.append(endpoint_data)
                await emit_progress("endpoint_discovered", endpoint_data)

            if res_body and ("api" in url.lower() or "view" in url.lower() or "admin" in url.lower()):
                discovered_ids = extract_entity_ids(res_body)
                new_ids = discovered_ids - known_entity_ids
                if new_ids:
                    known_entity_ids.update(new_ids)
                    await emit_progress(
                        "entity_id_discovered",
                        {"entity_ids": list(new_ids), "source_api": url},
                    )
        except Exception:
            pass

    return handle_response
