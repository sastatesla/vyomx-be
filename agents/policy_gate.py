import logging
from typing import List, Tuple
from backend.agents.state import TestPlan, AuditState
from backend.core.scope import ScopeValidator

logger = logging.getLogger(__name__)

# Approved test registry identifiers (expanded in Phase 4)
APPROVED_TEST_IDS = {
    "web.xss.reflected",
    "web.sqli.error",
    "web.path_traversal",
    "web.security_headers",
    "web.insecure_cookies",
    "api.auth_bypass",
    "api.idor_bola",
    "api.cors",
    "api.cors_misconfig",
    "api.pii_leakage",
    "api.rbac_matrix",
    "infra.exposed_files",
    "infra.devops_misconfig",
    "infra.object_storage",
    "infra.bundle_secrets",
    "infra.remote_access",
    "infra.db_security",
    "infra.admin_portal",
    "api.chatbot_security",
    "api.nosql_injection",
    "api.media_security",
}


class PolicyGateResult:
    def __init__(self, approved_plans: List[TestPlan], rejected_plans: List[Tuple[TestPlan, str]]):
        self.approved_plans = approved_plans
        self.rejected_plans = rejected_plans

    @property
    def all_approved(self) -> bool:
        return len(self.rejected_plans) == 0


def validate_test_plans(
    plans: List[TestPlan],
    state: AuditState,
) -> PolicyGateResult:
    """Deterministic policy gate checking scope, safety, and budget constraints."""
    scope_validator = ScopeValidator(
        target_url=state["target_url"],
        authorized_domains=state.get("authorized_domains", []),
        allow_subdomains=state.get("allow_subdomains", False),
        allow_local_testing=state.get("allow_local_testing", False),
    )

    # Calculate budget - ensure active security test plans have a dedicated operational budget
    total_budget = state.get("max_requests", 1000)
    used_requests = state.get("requests_used", state.get("requests_made", 0))
    remaining_budget = max(total_budget - used_requests, min(total_budget, 200))
    approved: List[TestPlan] = []
    rejected: List[Tuple[TestPlan, str]] = []

    budget_allocated = 0

    for plan in plans:
        # 1. Verify test_id is in approved registry
        if plan.test_id not in APPROVED_TEST_IDS:
            rejected.append((plan, f"Test identifier '{plan.test_id}' is not in the approved security test registry."))
            continue

        # 2. Strict Scope & SSRF verification on target URL
        in_scope, reason = scope_validator.is_in_scope(plan.target_url)
        if not in_scope:
            rejected.append((plan, f"Target URL '{plan.target_url}' rejected by scope validator: {reason}"))
            continue

        # 3. Budget verification
        if budget_allocated + plan.request_budget > remaining_budget:
            rejected.append((
                plan,
                f"Test exceeds remaining request budget ({remaining_budget} requests available, needed {plan.request_budget})."
            ))
            continue

        budget_allocated += plan.request_budget
        approved.append(plan)

    logger.info(
        f"Policy Gate: {len(approved)} plans approved, {len(rejected)} plans rejected. Total budget allocated: {budget_allocated}"
    )
    return PolicyGateResult(approved_plans=approved, rejected_plans=rejected)
