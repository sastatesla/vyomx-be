"""Chatbot widget detection and probe engagement."""

import asyncio
from typing import Any, Awaitable, Callable, Dict, Set
from urllib.parse import urlparse

from playwright.async_api import Page

CHAT_SELECTORS = [
    'button[aria-label*="chat" i]',
    'button[aria-label*="bot" i]',
    'button[aria-label*="assistant" i]',
    'button[aria-label*="ai" i]',
    '[data-testid*="chat" i]',
    '[id*="chat" i]',
    '[class*="chat-launcher" i]',
    '[class*="chatLauncher" i]',
    '[class*="chat-button" i]',
    '[class*="chatButton" i]',
    '[class*="chat-widget" i]',
    '[class*="chatWidget" i]',
    'button:has-text("Chat")',
    'button:has-text("Ask AI")',
    'button:has-text("Assistant")',
]


async def discover_and_engage_chatbot(
    page: Page,
    current_url: str,
    chat_triggered_hosts: Set[str],
    emit_progress: Callable[[str, Dict[str, Any]], Awaitable[None]],
) -> None:
    """Detect and click a visible chatbot launcher once per host."""
    current_host = urlparse(current_url).netloc
    if current_host in chat_triggered_hosts:
        return

    chatbot_selector = await page.evaluate(
        """
        (chatSelectors) => {
            for (const sel of chatSelectors) {
                try {
                    const el = document.querySelector(sel);
                    if (el && el.offsetParent !== null) {
                        return sel;
                    }
                } catch(e) {}
            }
            return null;
        }
        """,
        CHAT_SELECTORS,
    )
    if not chatbot_selector:
        return

    try:
        chat_triggered_hosts.add(current_host)
        await page.locator(chatbot_selector).first.click(timeout=2000)
        await asyncio.sleep(1.2)
        await emit_progress(
            "chatbot_discovered",
            {
                "url": current_url,
                "selector": chatbot_selector,
                "status": "Chatbot interface engaged and API captured",
            },
        )
    except Exception:
        pass
