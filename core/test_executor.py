"""Backward-compatible re-export shim for backend.core.execution."""

from backend.core.execution import (
    AuditRateLimiter,
    RateLimitedClient,
    calculate_evidence_based_priority,
    correlate_test_intelligence,
    decide_wave_test_plans,
    execute_test_plans_background,
    generate_adaptive_followup_hypotheses,
    harvest_confirmed_ids,
)

__all__ = [
    "AuditRateLimiter",
    "RateLimitedClient",
    "calculate_evidence_based_priority",
    "correlate_test_intelligence",
    "decide_wave_test_plans",
    "execute_test_plans_background",
    "generate_adaptive_followup_hypotheses",
    "harvest_confirmed_ids",
]
