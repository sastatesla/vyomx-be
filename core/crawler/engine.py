"""Core browser lifecycle and crawl coordination."""

import asyncio
import random
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set

from playwright.async_api import (
    Browser,
    BrowserContext,
    Page,
    TimeoutError as PlaywrightTimeoutError,
    async_playwright,
)

from backend.core.crawler.auth import (
    configure_context_auth,
    decode_jwt_payload_safe,
    extract_jwt_token,
    parse_auth_cookies,
    parse_auth_headers,
    parse_auth_storage,
)
from backend.core.crawler.chatbot import discover_and_engage_chatbot
from backend.core.crawler.frontier import StochasticFrontier
from backend.core.crawler.interactions import (
    expand_navigation_menus,
    extract_dom_links_and_media,
    extract_forms_data,
    perform_dynamic_exploration,
)
from backend.core.crawler.interception import create_response_handler, extract_entity_ids
from backend.core.deduplication import Deduplicator, normalize_url
from backend.core.network_collector import CapturedExchange
from backend.core.scope import ScopeValidator


class CrawlResult:
    """Aggregated output from a Playwright reconnaissance crawl."""

    def __init__(self) -> None:
        self.pages: List[Dict[str, Any]] = []
        self.endpoints: List[Dict[str, Any]] = []
        self.forms: List[Dict[str, Any]] = []
        self.network_exchanges: List[CapturedExchange] = []
        self.errors: List[str] = []
        self.pages_crawled: int = 0
        self.duration_seconds: float = 0.0


class PlaywrightCrawler:
    """Adaptive, non-deterministic, scope-enforcing Playwright crawler for attack surface mapping."""

    def __init__(
        self,
        scope_validator: ScopeValidator,
        max_depth: int = 3,
        max_pages: int = 100,
        page_timeout_ms: int = 15000,
        on_progress: Optional[Callable[[str, Dict[str, Any]], Awaitable[None]]] = None,
        auth_headers: Optional[str] = None,
        auth_cookies: Optional[str] = None,
    ) -> None:
        self.scope_validator = scope_validator
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.page_timeout_ms = page_timeout_ms
        self.on_progress = on_progress
        self.auth_headers = auth_headers
        self.auth_cookies = auth_cookies
        self.deduplicator = Deduplicator()
        self.stop_requested = False

    def request_stop(self) -> None:
        """Signal the crawler to stop gracefully."""
        self.stop_requested = True

    async def _emit_progress(self, event_type: str, data: Dict[str, Any]) -> None:
        if self.on_progress:
            try:
                await self.on_progress(event_type, data)
            except Exception:
                pass

    async def crawl(self, start_url: str) -> CrawlResult:
        """Execute the asynchronous reconnaissance crawl with multi-tenant and chatbot discovery."""
        result = CrawlResult()
        start_time = time.time()

        is_valid, reason = self.scope_validator.is_in_scope(start_url)
        if not is_valid:
            result.errors.append(f"Start URL rejected by scope validator: {reason}")
            return result

        session_storage, local_storage = parse_auth_storage(self.auth_headers)
        s_extra, l_extra = parse_auth_storage(self.auth_cookies)
        session_storage.update(s_extra)
        local_storage.update(l_extra)

        parsed_headers = parse_auth_headers(self.auth_headers)
        parsed_cookies = parse_auth_cookies(self.auth_cookies, start_url)

        for hk, hv in list(parsed_headers.items()):
            if hk.lower() == "cookie":
                extra_c = parse_auth_cookies(hv, start_url)
                existing_names = {c["name"] for c in parsed_cookies}
                for ec in extra_c:
                    if ec["name"] not in existing_names:
                        parsed_cookies.append(ec)

        jwt_token = extract_jwt_token(parsed_headers, parsed_cookies, session_storage)

        known_entity_ids: Set[str] = set()
        known_entity_ids.update(extract_entity_ids(start_url))
        known_entity_ids.update(extract_entity_ids(session_storage))
        known_entity_ids.update(extract_entity_ids(local_storage))
        if jwt_token:
            claims = decode_jwt_payload_safe(jwt_token)
            known_entity_ids.update(extract_entity_ids(claims))

        queue = StochasticFrontier()
        queue.push(start_url, 0)
        self.deduplicator.is_new_url(start_url)

        async with async_playwright() as p:
            browser: Browser = await p.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )

            context: BrowserContext = await browser.new_context(
                ignore_https_errors=True,
                user_agent=(
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 "
                    "Safari/537.36 AgenticPentestPlatform/0.1"
                ),
            )
            context.set_default_navigation_timeout(self.page_timeout_ms)

            await configure_context_auth(
                context=context,
                start_url=start_url,
                parsed_headers=parsed_headers,
                parsed_cookies=parsed_cookies,
                session_storage=session_storage,
                local_storage=local_storage,
                jwt_token=jwt_token,
            )

            page: Page = await context.new_page()
            chat_triggered_hosts: Set[str] = set()

            page.on(
                "response",
                create_response_handler(
                    deduplicator=self.deduplicator,
                    known_entity_ids=known_entity_ids,
                    network_exchanges=result.network_exchanges,
                    endpoints=result.endpoints,
                    emit_progress=self._emit_progress,
                ),
            )

            while queue and not self.stop_requested:
                if result.pages_crawled >= self.max_pages:
                    break

                current_url, depth = queue.pop_next(exploration_temperature=0.25)

                try:
                    await self._emit_progress("page_visiting", {"url": current_url, "depth": depth})

                    nav_response = await page.goto(
                        current_url,
                        wait_until="domcontentloaded",
                        timeout=self.page_timeout_ms,
                    )

                    try:
                        await page.wait_for_load_state("networkidle", timeout=2500)
                    except Exception:
                        pass

                    await asyncio.sleep(random.uniform(0.25, 0.6))
                    await perform_dynamic_exploration(page, session_storage, local_storage)

                    final_url = page.url
                    if final_url and final_url != current_url:
                        norm_final = normalize_url(final_url)
                        in_scope, _ = self.scope_validator.is_in_scope(norm_final)
                        if in_scope and self.deduplicator.is_new_url(norm_final):
                            queue.push(norm_final, depth + 1)
                        known_entity_ids.update(extract_entity_ids(norm_final))

                    status_code = nav_response.status if nav_response else 200
                    title = await page.title()

                    is_login = any(
                        k in current_url.lower() or k in final_url.lower() or k in title.lower()
                        for k in ("login", "signin", "auth")
                    )
                    is_admin = any(
                        k in current_url.lower() or k in final_url.lower()
                        for k in ("admin", "dashboard", "manage", "branch", "accounts", "employees")
                    )

                    await discover_and_engage_chatbot(
                        page=page,
                        current_url=current_url,
                        chat_triggered_hosts=chat_triggered_hosts,
                        emit_progress=self._emit_progress,
                    )

                    forms_data = await extract_forms_data(page)
                    for f in forms_data:
                        f["page_url"] = current_url
                        result.forms.append(f)

                    page_info = {
                        "url": current_url,
                        "status_code": status_code,
                        "title": title,
                        "depth": depth,
                        "is_login_page": is_login,
                        "is_admin_page": is_admin,
                        "has_forms": len(forms_data) > 0,
                        "forms": forms_data,
                    }
                    result.pages.append(page_info)
                    if status_code < 400:
                        result.pages_crawled += 1
                    await self._emit_progress("page_discovered", page_info)

                    if depth < self.max_depth:
                        await expand_navigation_menus(page)
                        extracted_links, extracted_media = await extract_dom_links_and_media(page)

                        for m_url in extracted_media:
                            m_norm = normalize_url(m_url)
                            m_in_scope, _ = self.scope_validator.is_in_scope(m_norm)
                            if m_in_scope and self.deduplicator.is_new_endpoint("GET", m_norm):
                                ep_media = {
                                    "url": m_norm,
                                    "method": "GET",
                                    "endpoint_type": "media",
                                    "status_code": 200,
                                    "content_type": "binary/media",
                                    "requires_auth": True,
                                }
                                result.endpoints.append(ep_media)
                                await self._emit_progress("endpoint_discovered", ep_media)

                        random.shuffle(extracted_links)
                        for raw_link in extracted_links:
                            normalized = normalize_url(raw_link)
                            in_scope, _ = self.scope_validator.is_in_scope(normalized)
                            if in_scope and self.deduplicator.is_new_url(normalized):
                                queue.push(normalized, depth + 1)

                except PlaywrightTimeoutError:
                    result.errors.append(f"Timeout visiting {current_url}")
                except Exception as e:
                    result.errors.append(f"Error on {current_url}: {str(e)}")

            await context.close()
            await browser.close()

        result.duration_seconds = time.time() - start_time
        return result
