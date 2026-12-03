"""Adaptive follow-up hypothesis generation from confirmed findings."""

import random
from typing import Any, Dict, List

from backend.agents.state import SecurityHypothesis
from backend.security_tests.base import TestExecutionResult


def generate_adaptive_followup_hypotheses(
    target_url: str,
    recent_findings: List[TestExecutionResult],
    shared_context: Dict[str, Any],
    iteration: int,
) -> List[SecurityHypothesis]:
    """
    Non-deterministic adaptive reasoning engine:
    Analyzes confirmed findings from previous test waves and dynamically formulates
    targeted follow-up hypotheses to probe deeper into compromised components.
    """
    followups: List[SecurityHypothesis] = []
    seen_targets = set()
    discovered_ids = shared_context.get("discovered_ids", [])

    for finding in recent_findings:
        url = finding.affected_url
        if not url or url in seen_targets:
            continue
        seen_targets.add(url)

        if finding.test_id == "api.auth_bypass":
            followups.extend([
                SecurityHypothesis(
                    id=f"hyp_deep_nosql_iter{iteration}_{len(followups)+1}",
                    category="injection",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Endpoint {url} confirmed unauthenticated access; test for NoSQL ($ne, $gt) operator injection to attempt unauthorized bulk database extraction.",
                    evidence_basis=[f"Confirmed vulnerability: {finding.title} at {url}"],
                    estimated_impact="critical",
                    estimated_likelihood="high",
                    estimated_cost=3,
                    suggested_test_ids=["api.nosql_injection"],
                    prerequisites=[],
                    expected_observations=["NoSQL operator payload returning bulk unauthenticated records"],
                ),
                SecurityHypothesis(
                    id=f"hyp_deep_idor_iter{iteration}_{len(followups)+2}",
                    category="idor",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Endpoint {url} lacks authentication; probe for horizontal IDOR/BOLA cross-tenant data access using discovered entity IDs.",
                    evidence_basis=[f"Confirmed unauthenticated route: {url}", f"Harvested entity IDs: {discovered_ids[:3]}"],
                    estimated_impact="critical",
                    estimated_likelihood="high",
                    estimated_cost=3,
                    suggested_test_ids=["api.idor_bola"],
                    prerequisites=[],
                    expected_observations=["Alternate entity data returned without ownership verification"],
                ),
                SecurityHypothesis(
                    id=f"hyp_deep_pii_iter{iteration}_{len(followups)+3}",
                    category="pii",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Unauthenticated access at {url}; probe for user/tenant PII leakage.",
                    evidence_basis=[f"Confirmed unauthenticated route: {url}"],
                    estimated_impact="high",
                    estimated_likelihood="high",
                    estimated_cost=2,
                    suggested_test_ids=["api.pii_leakage"],
                    prerequisites=[],
                    expected_observations=["Personal data disclosed in response body"],
                ),
            ])
        elif finding.test_id == "infra.bundle_secrets":
            discovered_routes = finding.evidence.get("internal_routes", [])
            for r_url in discovered_routes[:3]:
                followups.append(
                    SecurityHypothesis(
                        id=f"hyp_deep_secret_route_iter{iteration}_{len(followups)+1}",
                        category="auth",
                        target_url=r_url,
                        target_type="endpoint",
                        description=f"Deep-Dive Reasoning: Test disclosed internal route {r_url} (harvested from client bundle) for missing access controls and elevated privilege operations.",
                        evidence_basis=[f"Internal API route discovered in bundle secrets: {r_url}"],
                        estimated_impact="critical",
                        estimated_likelihood="high",
                        estimated_cost=3,
                        suggested_test_ids=["api.auth_bypass", "api.idor_bola"],
                        prerequisites=[],
                        expected_observations=["Disclosed internal route responding with sensitive administration data"],
                    )
                )
        elif finding.test_id == "api.idor_bola":
            followups.extend([
                SecurityHypothesis(
                    id=f"hyp_deep_rbac_iter{iteration}_{len(followups)+1}",
                    category="rbac",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Target {url} confirmed IDOR vulnerability; test multi-tenant RBAC matrix to evaluate cross-tenant permission escalation.",
                    evidence_basis=[f"Confirmed IDOR at {url}"],
                    estimated_impact="critical",
                    estimated_likelihood="high",
                    estimated_cost=3,
                    suggested_test_ids=["api.rbac_matrix"],
                    prerequisites=[],
                    expected_observations=["Cross-tenant entity modifications accepted"],
                ),
                SecurityHypothesis(
                    id=f"hyp_deep_media_idor_iter{iteration}_{len(followups)+2}",
                    category="media",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Target {url} confirmed IDOR; test user-uploaded media, invoices, and documents for unauthenticated external access and predictable path guessing.",
                    evidence_basis=[f"Confirmed IDOR at {url}"],
                    estimated_impact="critical",
                    estimated_likelihood="high",
                    estimated_cost=3,
                    suggested_test_ids=["api.media_security"],
                    prerequisites=[],
                    expected_observations=["Unauthenticated media disclosure and predictable document guessing"],
                ),
                SecurityHypothesis(
                    id=f"hyp_deep_pii_iter{iteration}_{len(followups)+3}",
                    category="pii",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Target {url} confirmed IDOR; probe for sensitive tenant PII, tax documents, or salary data disclosure.",
                    evidence_basis=[f"Confirmed IDOR at {url}"],
                    estimated_impact="high",
                    estimated_likelihood="high",
                    estimated_cost=2,
                    suggested_test_ids=["api.pii_leakage"],
                    prerequisites=[],
                    expected_observations=["Sensitive tenant PII fields returned in body"],
                ),
                SecurityHypothesis(
                    id=f"hyp_deep_nosql_iter{iteration}_{len(followups)+4}",
                    category="injection",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Target {url} confirmed IDOR; test NoSQL operator injection to extract unauthorized entity collections.",
                    evidence_basis=[f"Confirmed IDOR at {url}"],
                    estimated_impact="critical",
                    estimated_likelihood="high",
                    estimated_cost=3,
                    suggested_test_ids=["api.nosql_injection"],
                    prerequisites=[],
                    expected_observations=["NoSQL operator payload matching alternate tenant records"],
                ),
            ])
        elif finding.test_id == "api.chatbot_security":
            followups.append(
                SecurityHypothesis(
                    id=f"hyp_deep_chat_inj_iter{iteration}_{len(followups)+1}",
                    category="ai",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Chatbot assistant at {url} leaked context; probe for prompt injection, indirect instruction hijacking, and SSRF tool misuse.",
                    evidence_basis=[f"Chatbot security weakness confirmed at {url}"],
                    estimated_impact="critical",
                    estimated_likelihood="high",
                    estimated_cost=4,
                    suggested_test_ids=["api.chatbot_security"],
                    prerequisites=[],
                    expected_observations=["Model executing safety override canaries or SSRF queries"],
                )
            )
        elif finding.test_id == "api.nosql_injection":
            followups.extend([
                SecurityHypothesis(
                    id=f"hyp_deep_nosql_auth_iter{iteration}_{len(followups)+1}",
                    category="auth",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Endpoint {url} evaluated NoSQL operators; test authentication routes with operator injection to achieve unauthenticated login.",
                    evidence_basis=[f"NoSQL operator injection confirmed at {url}"],
                    estimated_impact="critical",
                    estimated_likelihood="high",
                    estimated_cost=3,
                    suggested_test_ids=["api.auth_bypass"],
                    prerequisites=[],
                    expected_observations=["NoSQL payload bypassing authentication token requirement"],
                ),
                SecurityHypothesis(
                    id=f"hyp_deep_nosql_dump_iter{iteration}_{len(followups)+2}",
                    category="pii",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Endpoint {url} evaluated NoSQL operators; probe for bulk PII leakage via wildcard filtering.",
                    evidence_basis=[f"NoSQL operator injection confirmed at {url}"],
                    estimated_impact="critical",
                    estimated_likelihood="high",
                    estimated_cost=3,
                    suggested_test_ids=["api.pii_leakage"],
                    prerequisites=[],
                    expected_observations=["Bulk records containing emails, phones, or employee records"],
                ),
            ])
        elif finding.test_id == "api.pii_leakage":
            followups.extend([
                SecurityHypothesis(
                    id=f"hyp_deep_pii_idor_iter{iteration}_{len(followups)+1}",
                    category="idor",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Endpoint {url} disclosed PII fields; correlate extracted entity IDs with secondary tenant IDOR vectors.",
                    evidence_basis=[f"PII exposure confirmed at {url}"],
                    estimated_impact="critical",
                    estimated_likelihood="high",
                    estimated_cost=3,
                    suggested_test_ids=["api.idor_bola"],
                    prerequisites=[],
                    expected_observations=["Cross-entity PII records returned without authentication validation"],
                ),
                SecurityHypothesis(
                    id=f"hyp_deep_pii_rbac_iter{iteration}_{len(followups)+2}",
                    category="rbac",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Endpoint {url} disclosed PII fields; probe RBAC boundaries.",
                    evidence_basis=[f"PII exposure confirmed at {url}"],
                    estimated_impact="high",
                    estimated_likelihood="high",
                    estimated_cost=3,
                    suggested_test_ids=["api.rbac_matrix"],
                    prerequisites=[],
                    expected_observations=["Administrative records returned to low-privilege token"],
                ),
            ])
        elif finding.test_id == "web.sqli.error":
            followups.append(
                SecurityHypothesis(
                    id=f"hyp_deep_sqli_db_iter{iteration}_{len(followups)+1}",
                    category="injection",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: SQL error disclosed at {url}; probe for database exposure and backend security controls.",
                    evidence_basis=[f"SQL injection weakness confirmed at {url}"],
                    estimated_impact="critical",
                    estimated_likelihood="high",
                    estimated_cost=3,
                    suggested_test_ids=["infra.db_security", "api.pii_leakage"],
                    prerequisites=[],
                    expected_observations=["Database schema or record exposure"],
                )
            )
        elif finding.test_id in ("infra.db_security", "infra.remote_access"):
            followups.append(
                SecurityHypothesis(
                    id=f"hyp_deep_infra_auth_iter{iteration}_{len(followups)+1}",
                    category="auth",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Infrastructure service exposed at {url}; test API authentication bypass.",
                    evidence_basis=[f"Exposed service confirmed at {url}"],
                    estimated_impact="critical",
                    estimated_likelihood="high",
                    estimated_cost=3,
                    suggested_test_ids=["api.auth_bypass"],
                    prerequisites=[],
                    expected_observations=["Bypassed authentication on related API routes"],
                )
            )
        elif finding.test_id == "api.media_security":
            followups.append(
                SecurityHypothesis(
                    id=f"hyp_deep_media_pii_iter{iteration}_{len(followups)+1}",
                    category="pii",
                    target_url=url,
                    target_type="endpoint",
                    description=f"Deep-Dive Reasoning: Media endpoint {url} exposed files; probe for sensitive tenant PII, tax documents, or salary data disclosure in document downloads.",
                    evidence_basis=[f"Media access weakness confirmed at {url}"],
                    estimated_impact="critical",
                    estimated_likelihood="high",
                    estimated_cost=3,
                    suggested_test_ids=["api.pii_leakage", "api.idor_bola"],
                    prerequisites=[],
                    expected_observations=["Personal identification, payroll, or confidential files exposed"],
                )
            )

    random.shuffle(followups)
    return followups
