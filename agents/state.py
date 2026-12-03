import operator
from typing import Annotated, Any, Dict, List, Optional, TypedDict
from pydantic import BaseModel, Field


class SecurityHypothesis(BaseModel):
    """An AI-reasoned hypothesis about a potential security weakness."""
    id: str = Field(..., description="Unique hypothesis identifier, e.g. hyp_xss_01")
    category: str = Field(..., description="Vulnerability category: xss | sqli | idor | ssrf | headers | exposed_files")
    target_url: str = Field(..., description="Target URL where the potential issue exists")
    target_type: str = Field("endpoint", description="Target type: page | endpoint | form | parameter")
    description: str = Field(..., description="Technical rationale behind this hypothesis")
    evidence_basis: List[str] = Field(default_factory=list, description="Observations that support this hypothesis")
    estimated_impact: str = Field("medium", description="critical | high | medium | low")
    estimated_likelihood: str = Field("medium", description="high | medium | low")
    estimated_cost: int = Field(5, description="Estimated HTTP requests needed to test")
    suggested_test_ids: List[str] = Field(default_factory=list, description="Approved test identifiers from registry")
    prerequisites: List[str] = Field(default_factory=list, description="Required conditions before running")
    expected_observations: List[str] = Field(default_factory=list, description="What observation would prove the hypothesis")


class HypothesisBatch(BaseModel):
    """Structured collection of ranked security hypotheses."""
    hypotheses: List[SecurityHypothesis] = Field(default_factory=list)
    reasoning_summary: str = Field(..., description="Executive summary of attack surface reasoning")
    stop_recommended: bool = Field(False, description="Whether the planner recommends stopping investigation")
    stop_reason: Optional[str] = None


class TestPlan(BaseModel):
    """A concrete, policy-validated security test plan."""
    __test__ = False  # Prevent pytest from treating as a test class
    hypothesis_id: str
    test_id: str
    target_url: str
    parameters: Dict[str, Any] = Field(default_factory=dict)
    request_budget: int = 5
    timeout_seconds: int = 15


class TestPlanBatch(BaseModel):
    """Batch of planned tests."""
    __test__ = False
    plans: List[TestPlan] = Field(default_factory=list)
    skipped_hypotheses: List[Dict[str, str]] = Field(default_factory=list)


class AuditState(TypedDict):
    """State schema for the LangGraph penetration testing workflow."""
    audit_id: str
    target_url: str
    authorized_domains: List[str]
    allow_subdomains: bool
    allow_local_testing: bool
    test_categories: List[str]

    # Budgets
    max_requests: int
    requests_used: int
    max_duration_seconds: int
    start_time: float

    # Discovered Attack Surface
    discovered_pages: List[Dict[str, Any]]
    discovered_endpoints: List[Dict[str, Any]]
    discovered_forms: List[Dict[str, Any]]

    # AI Reasoning
    messages: Annotated[List[Dict[str, Any]], operator.add]
    hypotheses: List[Dict[str, Any]]
    test_plans: List[Dict[str, Any]]
    investigation_iteration: int
    max_investigation_iterations: int

    # Results
    test_results: Annotated[List[Dict[str, Any]], operator.add]
    findings: Annotated[List[Dict[str, Any]], operator.add]
    attack_paths: List[Dict[str, Any]]

    # Execution control
    current_stage: str
    active_testing_approved: bool
    stop_requested: bool
    error: Optional[str]
