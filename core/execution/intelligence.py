"""Cross-test intelligence sharing, token elevation, and entity ID harvesting."""

from typing import Any, Dict

import httpx

from backend.core.crawler import extract_entity_ids
from backend.core.event_bus import event_bus
from backend.security_tests.base import TestExecutionResult


async def correlate_test_intelligence(
    audit_id: str,
    test_id: str,
    test_res: TestExecutionResult,
    client: httpx.AsyncClient,
    custom_headers: Dict[str, str],
    shared_context: Dict[str, Any],
) -> None:
    """Elevate leaked credentials and record newly discovered internal routes."""
    if test_id != "infra.bundle_secrets" or test_res.status != "confirmed":
        return

    secrets_found = test_res.evidence.get("secrets", [])
    for s in secrets_found:
        if s.get("type") == "Hardcoded JWT Token" and not any(
            k.lower() == "authorization" for k in custom_headers
        ):
            leaked_jwt = s.get("secret")
            if leaked_jwt:
                client.headers["Authorization"] = f"Bearer {leaked_jwt}"
                shared_context.setdefault("leaked_secrets", []).append(leaked_jwt)
                await event_bus.broadcast(
                    audit_id,
                    "credential_correlated",
                    "CORRELATION: Leaked JWT token extracted from client bundle; elevated credentials for downstream API tests.",
                    {"token_type": "JWT", "source": "bundle_secrets"},
                )

    routes_found = test_res.evidence.get("internal_routes", [])
    for r_route in routes_found:
        if r_route not in shared_context.setdefault("discovered_routes", []):
            shared_context["discovered_routes"].append(r_route)


def harvest_confirmed_ids(test_res: TestExecutionResult, shared_context: Dict[str, Any]) -> None:
    """Harvest any newly observed entity IDs from confirmed test observations."""
    discovered = shared_context.setdefault("discovered_ids", [])
    for obs in test_res.observations:
        for fid in extract_entity_ids(obs):
            if fid not in discovered:
                discovered.append(fid)
