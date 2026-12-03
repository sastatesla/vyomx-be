"""DOM interaction, form extraction, and SPA link/media discovery."""

import asyncio
import random
from typing import Any, Dict, List, Tuple

from playwright.async_api import Page


async def perform_dynamic_exploration(
    page: Page,
    session_storage: Dict[str, str],
    local_storage: Dict[str, str],
) -> None:
    """Scroll, click interactive tabs, fuzz search inputs, and re-assert storage."""
    try:
        await page.evaluate(
            """
            () => {
                window.scrollBy({ top: Math.min(window.innerHeight * 1.5, document.body.scrollHeight), behavior: 'smooth' });
            }
            """
        )
        await asyncio.sleep(random.uniform(0.15, 0.35))
    except Exception:
        pass

    try:
        tab_clicked = await page.evaluate(
            """
            () => {
                const clickable = [];
                document.querySelectorAll('[role="tab"], .tab, button:not([type="submit"]), [role="button"], details summary, [data-tab]').forEach((el, idx) => {
                    if (el.offsetParent !== null && !el.disabled && idx < 20) {
                        const txt = (el.innerText || el.getAttribute('aria-label') || '').trim();
                        if (txt.length > 0 && txt.length < 25 && !txt.toLowerCase().includes('delete') && !txt.toLowerCase().includes('logout')) {
                            clickable.push(el);
                        }
                    }
                });
                if (clickable.length > 0) {
                    const randEl = clickable[Math.floor(Math.random() * clickable.length)];
                    randEl.click();
                    return randEl.innerText.trim();
                }
                return null;
            }
            """
        )
        if tab_clicked:
            await asyncio.sleep(random.uniform(0.2, 0.45))
    except Exception:
        pass

    try:
        has_search = await page.evaluate(
            """
            () => {
                const inp = document.querySelector('input[type="search"], input[placeholder*="search" i], input[placeholder*="filter" i], input[name*="search" i]');
                return (inp && inp.offsetParent !== null) ? true : false;
            }
            """
        )
        if has_search:
            fuzz_query = random.choice(["search", "admin", "active", "1", "company", "test"])
            await page.fill(
                'input[type="search"], input[placeholder*="search" i], input[placeholder*="filter" i], input[name*="search" i]',
                fuzz_query,
            )
            await page.keyboard.press("Enter")
            await asyncio.sleep(random.uniform(0.2, 0.4))
    except Exception:
        pass

    if session_storage or local_storage:
        await page.evaluate(
            """
            (items) => {
                try {
                    for (const [k, v] of Object.entries(items.session)) {
                        if (!sessionStorage.getItem(k)) {
                            sessionStorage.setItem(k, v);
                        }
                    }
                    for (const [k, v] of Object.entries(items.local)) {
                        if (!localStorage.getItem(k)) {
                            localStorage.setItem(k, v);
                        }
                    }
                } catch(e) {}
            }
            """,
            {"session": session_storage, "local": local_storage},
        )


async def extract_forms_data(page: Page) -> List[Dict[str, Any]]:
    """Extract forms and standalone SPA inputs from the live DOM."""
    return await page.evaluate(
        """
        () => {
            let forms = Array.from(document.querySelectorAll('form'));
            if (forms.length === 0) {
                const standaloneInputs = document.querySelectorAll('input:not([type="hidden"]), textarea, select, [contenteditable="true"]');
                if (standaloneInputs.length > 0) {
                    forms = [document.body];
                }
            }
            return forms.map((form) => {
                const inputs = Array.from(form.querySelectorAll('input, textarea, select, [contenteditable="true"]')).map((i, idx) => {
                    let name = i.name || i.id || i.getAttribute('placeholder') || i.getAttribute('aria-label') || (i.type ? `${i.type}_${idx}` : `input_${idx}`);
                    return {
                        name: name.trim(),
                        type: i.type || i.tagName.toLowerCase(),
                        value: i.value || i.innerText || '',
                        required: i.required || false
                    };
                }).filter(i => i.name.length > 0);

                const isChat = Array.from(form.querySelectorAll('input, textarea')).some(inp => {
                    const ph = (inp.getAttribute('placeholder') || '').toLowerCase();
                    return ph.includes('chat') || ph.includes('message') || ph.includes('ask');
                });

                return {
                    action: form.action || window.location.href,
                    method: (form.method || 'POST').toUpperCase(),
                    enctype: form.enctype || 'application/x-www-form-urlencoded',
                    has_file_upload: Array.from(form.querySelectorAll('input[type="file"]')).length > 0,
                    is_chat_interface: isChat,
                    inputs: inputs
                };
            }).filter(f => f.inputs.length > 0);
        }
        """
    )


async def expand_navigation_menus(page: Page) -> None:
    """Expand collapsed navigation accordions, drawers, and menus."""
    try:
        await page.evaluate(
            """
            () => {
                const triggers = document.querySelectorAll(
                    'nav button[aria-expanded="false"], ' +
                    'aside button[aria-expanded="false"], ' +
                    'header button[aria-expanded="false"], ' +
                    '[role="navigation"] button[aria-expanded="false"], ' +
                    'details:not([open]) summary, ' +
                    'button[aria-haspopup="menu"]'
                );
                triggers.forEach((btn, idx) => {
                    if (idx < 8) {
                        try { btn.click(); } catch(e) {}
                    }
                });
            }
            """
        )
        await asyncio.sleep(random.uniform(0.15, 0.3))
    except Exception:
        pass


async def extract_dom_links_and_media(page: Page) -> Tuple[List[str], List[str]]:
    """Extract genuine in-DOM navigation links and media/document URLs."""
    dom_extraction = await page.evaluate(
        """
        () => {
            const discovered = new Set();
            const currentOrigin = window.location.origin;

            const invalidExtensions = [
                '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico', '.bmp', '.tiff',
                '.css', '.js', '.mjs', '.map',
                '.woff', '.woff2', '.ttf', '.eot', '.otf',
                '.pdf', '.zip', '.tar', '.gz', '.rar', '.7z',
                '.txt', '.xml', '.json', '.csv', '.tsv',
                '.mp3', '.mp4', '.avi', '.mov', '.webm'
            ];

            function addUrl(val) {
                if (!val || typeof val !== 'string') return;
                const trimmed = val.trim();
                if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('javascript:') || trimmed.startsWith('mailto:') || trimmed.startsWith('tel:') || trimmed.startsWith('data:')) return;

                try {
                    const urlObj = new URL(trimmed, currentOrigin);
                    if (urlObj.protocol !== 'http:' && urlObj.protocol !== 'https:') return;

                    const pathname = urlObj.pathname.toLowerCase();
                    for (const ext of invalidExtensions) {
                        if (pathname.endsWith(ext)) return;
                    }

                    urlObj.hash = '';
                    discovered.add(urlObj.href);
                } catch(e) {}
            }

            document.querySelectorAll('a[href]').forEach(a => {
                addUrl(a.getAttribute('href') || a.href);
            });

            document.querySelectorAll('[data-href], [to], [data-path], [data-url], [data-route], [data-navigate], [role="link"]').forEach(el => {
                const val = el.getAttribute('href') ||
                            el.getAttribute('data-href') ||
                            el.getAttribute('to') ||
                            el.getAttribute('data-path') ||
                            el.getAttribute('data-url') ||
                            el.getAttribute('data-route') ||
                            el.getAttribute('data-navigate');
                addUrl(val);
            });

            document.querySelectorAll('nav a, aside a, header a, footer a, [role="navigation"] a, [role="menu"] a, [role="menuitem"]').forEach(el => {
                const href = el.getAttribute('href') || el.getAttribute('data-href');
                addUrl(href);
            });

            const mediaList = [];
            const mediaExts = ['.pdf', '.png', '.jpg', '.jpeg', '.webp', '.svg', '.docx', '.xlsx', '.csv', '.zip'];
            function checkMedia(val) {
                if (!val || typeof val !== 'string') return;
                try {
                    const u = new URL(val.trim(), currentOrigin);
                    if (u.protocol === 'http:' || u.protocol === 'https:') {
                        const p = u.pathname.toLowerCase();
                        if (mediaExts.some(ext => p.endsWith(ext)) || p.includes('/uploads/') || p.includes('/media/') || p.includes('/files/') || p.includes('/documents/') || p.includes('/invoices/') || p.includes('/storage/')) {
                            u.hash = '';
                            mediaList.push(u.href);
                        }
                    }
                } catch(e) {}
            }

            document.querySelectorAll('img[src], source[src], video[src], audio[src], a[href], [data-src], [data-url]').forEach(el => {
                checkMedia(el.getAttribute('src') || el.src || el.getAttribute('href') || el.href || el.getAttribute('data-src') || el.getAttribute('data-url'));
            });

            return {
                "page_links": Array.from(discovered),
                "media_links": Array.from(new Set(mediaList)),
            };
        }
        """
    )
    if isinstance(dom_extraction, dict):
        return dom_extraction.get("page_links", []), dom_extraction.get("media_links", [])
    return list(dom_extraction or []), []
