"""Wave decision engine and evidence-based priority scoring."""

import random
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from sqlalchemy import select

from backend.agents.planner import create_test_plans_from_hypotheses
from backend.agents.policy_gate import validate_test_plans
from backend.agents.state import AuditState, TestPlan
from backend.core.crawler import extract_entity_ids
from backend.core.execution.adaptive_agent import generate_adaptive_followup_hypotheses
from backend.database import async_session_factory
from backend.models.asset import DiscoveredEndpoint, DiscoveredPage
from backend.security_tests.base import TestExecutionResult

CRITICAL_MODULES: Dict[str, float] = {
    "api.idor_bola": 125.0,
    "api.auth_bypass": 120.0,
    "api.nosql_injection": 115.0,
    "api.chatbot_security": 110.0,
    "api.media_security": 108.0,
    "api.rbac_matrix": 105.0,
    "api.pii_leakage": 100.0,
    "infra.bundle_secrets": 95.0,
    "web.sqli.error": 90.0,
    "infra.db_security": 85.0,
    "infra.remote_access": 80.0,
    "infra.exposed_files": 60.0,
    "infra.devops_misconfig": 55.0,
    "infra.object_storage": 50.0,
    "api.cors": 40.0,
    "web.insecure_cookies": 35.0,
    "web.security_headers": 30.0,
    "web.xss.reflected": 25.0,
}


def calculate_evidence_based_priority(plan: TestPlan, shared_context: Dict[str, Any]) -> float:
    """
    Non-deterministic, evidence-driven priority scoring.
    Heavily weights critical system-level attack vectors and applies stochastic jitter.
    """
    base = CRITICAL_MODULES.get(plan.test_id, 50.0)
    u_lower = plan.target_url.lower()

    discovered_ids = shared_context.get("discovered_ids", [])
    if any(str(eid).lower() in u_lower for eid in discovered_ids):
        if plan.test_id in ("api.idor_bola", "api.auth_bypass", "api.nosql_injection", "api.pii_leakage", "api.rbac_matrix"):
            base += 60.0

    if any(k in u_lower for k in ("/admin", "/company", "/branch", "/accounts", "/employee", "/user", "/billing", "/settings")):
        base += 40.0

    if any(k in u_lower for k in ("chat", "bot", "assistant", "ai")) and plan.test_id == "api.chatbot_security":
        base += 50.0

    if any(k in u_lower for k in shared_context.get("discovered_routes", [])):
        base += 35.0

    if any(
        k in u_lower
        for k in ("media", "upload", "storage", "file", "document", "invoice", "attachment", ".pdf", ".png", ".jpg", ".docx")
    ) and plan.test_id == "api.media_security":
        base += 50.0

    return base * random.uniform(0.80, 1.30)


async def decide_wave_test_plans(
    audit_id: str,
    target_url: str,
    all_results: List[TestExecutionResult],
    shared_context: Dict[str, Any],
    executed_probes: Set[Tuple[str, str]],
    iteration: int,
    seed_plans: Optional[List[TestPlan]] = None,
    allow_local_testing: bool = False,
    max_plans_per_wave: int = 25,
) -> Tuple[List[TestPlan], str]:
    """
    Unified Wave Decision Engine:
    Evaluates accumulated evidence state to autonomously decide the next highest-value
    unprobed security test plans.
    """
    candidate_plans: List[TestPlan] = []

    async with async_session_factory() as session:
        pages = (await session.execute(select(DiscoveredPage).where(DiscoveredPage.audit_id == audit_id))).scalars().all()
        endpoints = (await session.execute(select(DiscoveredEndpoint).where(DiscoveredEndpoint.audit_id == audit_id))).scalars().all()

    discovered_ids = set(shared_context.get("discovered_ids", []))
    for p in pages:
        discovered_ids.update(extract_entity_ids(p.url))
    for ep in endpoints:
        discovered_ids.update(extract_entity_ids(ep.url))
    shared_context["discovered_ids"] = list(discovered_ids)

    confirmed_findings = [r for r in all_results if r.status == "confirmed"]
    if confirmed_findings:
        followup_hypotheses = generate_adaptive_followup_hypotheses(
            target_url=target_url,
            recent_findings=confirmed_findings,
            shared_context=shared_context,
            iteration=iteration,
        )
        if followup_hypotheses:
            candidate_plans.extend(create_test_plans_from_hypotheses(followup_hypotheses))

    for ep in endpoints:
        ep_url = ep.url
        ep_lower = ep_url.lower()

        has_entity_id = any(str(eid).lower() in ep_lower for eid in discovered_ids) or any(
            c in ep_url for c in ("?", "=", "/6", "/5")
        )
        if has_entity_id:
            candidate_plans.extend([
                TestPlan(hypothesis_id=f"hyp_dec_idor_{iteration}", test_id="api.idor_bola", target_url=ep_url, request_budget=6, timeout_seconds=12),
                TestPlan(hypothesis_id=f"hyp_dec_nosql_{iteration}", test_id="api.nosql_injection", target_url=ep_url, request_budget=6, timeout_seconds=12),
                TestPlan(hypothesis_id=f"hyp_dec_auth_{iteration}", test_id="api.auth_bypass", target_url=ep_url, request_budget=6, timeout_seconds=12),
                TestPlan(hypothesis_id=f"hyp_dec_pii_{iteration}", test_id="api.pii_leakage", target_url=ep_url, request_budget=4, timeout_seconds=10),
            ])

        if any(k in ep_lower for k in ("/admin", "/company", "/branch", "/accounts", "/employee", "/user", "/billing", "/settings")):
            candidate_plans.extend([
                TestPlan(hypothesis_id=f"hyp_dec_admin_auth_{iteration}", test_id="api.auth_bypass", target_url=ep_url, request_budget=6, timeout_seconds=12),
                TestPlan(hypothesis_id=f"hyp_dec_rbac_{iteration}", test_id="api.rbac_matrix", target_url=ep_url, request_budget=6, timeout_seconds=12),
            ])

        if any(k in ep_lower for k in ("chat", "bot", "assistant", "ai")):
            candidate_plans.append(
                TestPlan(hypothesis_id=f"hyp_dec_chat_{iteration}", test_id="api.chatbot_security", target_url=ep_url, request_budget=6, timeout_seconds=15)
            )

        if getattr(ep, "endpoint_type", "") == "media" or any(
            k in ep_lower for k in ("/media", "/upload", "/storage", "/file", "/document", "/invoice", "/attachment", ".pdf", ".png", ".jpg", ".docx")
        ):
            candidate_plans.append(
                TestPlan(hypothesis_id=f"hyp_dec_media_{iteration}", test_id="api.media_security", target_url=ep_url, request_budget=8, timeout_seconds=15)
            )

        candidate_plans.extend([
            TestPlan(hypothesis_id=f"hyp_dec_cors_{iteration}", test_id="api.cors", target_url=ep_url, request_budget=3, timeout_seconds=8),
            TestPlan(hypothesis_id=f"hyp_dec_sqli_{iteration}", test_id="web.sqli.error", target_url=ep_url, request_budget=5, timeout_seconds=10),
        ])

    for p in pages:
        candidate_plans.extend([
            TestPlan(hypothesis_id=f"hyp_dec_page_bundle_{iteration}", test_id="infra.bundle_secrets", target_url=p.url, request_budget=4, timeout_seconds=10),
            TestPlan(hypothesis_id=f"hyp_dec_page_cookie_{iteration}", test_id="web.insecure_cookies", target_url=p.url, request_budget=3, timeout_seconds=8),
            TestPlan(hypothesis_id=f"hyp_dec_page_sec_{iteration}", test_id="web.security_headers", target_url=p.url, request_budget=2, timeout_seconds=6),
        ])

    infra_tests = [
        "infra.bundle_secrets",
        "infra.exposed_files",
        "infra.devops_misconfig",
        "infra.object_storage",
        "api.media_security",
        "infra.remote_access",
        "infra.db_security",
        "web.insecure_cookies",
        "web.security_headers",
    ]
    for itest in infra_tests:
        candidate_plans.append(
            TestPlan(hypothesis_id=f"hyp_dec_infra_{iteration}", test_id=itest, target_url=target_url, request_budget=5, timeout_seconds=10)
        )

    for r_url in shared_context.get("discovered_routes", []):
        candidate_plans.extend([
            TestPlan(hypothesis_id=f"hyp_dec_route_auth_{iteration}", test_id="api.auth_bypass", target_url=r_url, request_budget=6, timeout_seconds=12),
            TestPlan(hypothesis_id=f"hyp_dec_route_idor_{iteration}", test_id="api.idor_bola", target_url=r_url, request_budget=6, timeout_seconds=12),
            TestPlan(hypothesis_id=f"hyp_dec_route_nosql_{iteration}", test_id="api.nosql_injection", target_url=r_url, request_budget=6, timeout_seconds=12),
        ])

    if seed_plans:
        candidate_plans.extend(seed_plans)

    unprobed_plans: List[TestPlan] = []
    seen_in_batch: Set[Tuple[str, str]] = set()
    for plan in candidate_plans:
        key = (plan.test_id, plan.target_url)
        if key not in executed_probes and key not in seen_in_batch:
            seen_in_batch.add(key)
            unprobed_plans.append(plan)

    if not unprobed_plans:
        return ([], "Attack surface fully probed; no unexecuted candidate vectors remain.")

    audit_state: AuditState = {
        "audit_id": audit_id,
        "target_url": target_url,
        "authorized_domains": [urlparse(target_url).netloc],
        "allow_subdomains": True,
        "allow_local_testing": allow_local_testing,
        "test_categories": ["auth", "idor", "injection", "ai", "rbac", "secrets", "storage", "devops", "headers"],
        "max_requests": 10000,
        "requests_used": 0,
        "max_duration_seconds": 3600,
        "start_time": 0.0,
        "discovered_pages": [],
        "discovered_endpoints": [],
        "discovered_forms": [],
        "messages": [],
        "hypotheses": [],
        "test_plans": [],
        "investigation_iteration": iteration,
        "max_investigation_iterations": 5,
        "test_results": [],
        "findings": [],
        "attack_paths": [],
        "current_stage": "penetration_testing",
        "active_testing_approved": True,
        "stop_requested": False,
        "error": None,
    }
    gate_res = validate_test_plans(unprobed_plans, audit_state)
    approved = gate_res.approved_plans

    if not approved:
        return ([], "No candidate plans approved by policy gate.")

    scored_plans = [(calculate_evidence_based_priority(plan, shared_context), plan) for plan in approved]
    scored_plans.sort(key=lambda x: x[0], reverse=True)
    selected_plans = [p for _, p in scored_plans[:max_plans_per_wave]]

    if len(selected_plans) > 4:
        top_slice = selected_plans[:6]
        random.shuffle(top_slice)
        selected_plans = top_slice + selected_plans[6:]

    confirmed_count = sum(1 for r in all_results if r.status == "confirmed")
    reasoning_summary = (
        f"AUTONOMOUS DECISION-DRIVEN EXECUTION :: Iteration {iteration}/5 — Evaluated {len(approved)} available vectors "
        f"across {len(shared_context.get('discovered_ids', []))} entity IDs and {confirmed_count} confirmed findings. "
        f"Selected {len(selected_plans)} prioritized tests targeting critical system-level vulnerabilities "
        f"(IDOR, Auth Bypass, NoSQL Injection, Chatbot Security) with stochastic permutation."
    )

    return (selected_plans, reasoning_summary)
