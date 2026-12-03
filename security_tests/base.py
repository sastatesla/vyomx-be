from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
import httpx


class SafetyClassification(str, Enum):
    PASSIVE = "passive"          # Read-only observation, zero payload injection
    SAFE_ACTIVE = "safe_active"  # Non-destructive canary/probe payloads only
    ACTIVE = "active"            # Deeper tests requiring explicit policy authorization


class TestMetadata(BaseModel):
    __test__ = False
    test_id: str
    category: str  # xss | sqli | idor | headers | exposed_files | cors
    description: str
    safety_classification: SafetyClassification
    request_budget: int = 5
    timeout_seconds: int = 15
    expected_observations: List[str] = Field(default_factory=list)


class TestContext(BaseModel):
    __test__ = False
    audit_id: str
    target_url: str
    parameters: Dict[str, Any] = Field(default_factory=dict)
    allow_local_testing: bool = False
    http_timeout: float = 10.0


class TestExecutionResult(BaseModel):
    __test__ = False
    test_id: str
    status: str  # confirmed | not_vulnerable | inconclusive | error
    severity: str = "info"  # critical | high | medium | low | info
    confidence: str = "medium"  # confirmed | high | medium | low
    title: str
    description: str
    remediation: Optional[str] = None
    affected_url: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    observations: List[str] = Field(default_factory=list)
    requests_made: int = 1


class SecurityTest(ABC):
    metadata: TestMetadata

    @abstractmethod
    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        """Execute a deterministic, bounded, policy-approved security test."""
        ...
