"""Modular Playwright reconnaissance crawler package."""

from backend.core.crawler.auth import (
    decode_jwt_payload_safe,
    extract_jwt_token,
    parse_auth_cookies,
    parse_auth_headers,
    parse_auth_storage,
)
from backend.core.crawler.engine import CrawlResult, PlaywrightCrawler
from backend.core.crawler.frontier import StochasticFrontier
from backend.core.crawler.interception import extract_entity_ids

__all__ = [
    "CrawlResult",
    "PlaywrightCrawler",
    "StochasticFrontier",
    "decode_jwt_payload_safe",
    "extract_entity_ids",
    "extract_jwt_token",
    "parse_auth_cookies",
    "parse_auth_headers",
    "parse_auth_storage",
]
