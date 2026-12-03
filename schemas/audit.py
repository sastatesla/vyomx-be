from typing import List, Optional
from datetime import datetime
from pydantic import BaseModel, Field, HttpUrl


class AuditCreateRequest(BaseModel):
    """Payload to initiate a new security audit."""
    target_url: str = Field(..., description="Target website public URL")
    name: Optional[str] = Field("Security Audit", description="Friendly audit title")
    authorized_domains: Optional[List[str]] = Field(default_factory=list, description="Explicit domains in scope")
    allow_subdomains: bool = Field(False, description="Whether subdomains of target are in scope")
    authorization_confirmed: bool = Field(..., description="User explicit acknowledgment of authorization")
    max_requests: int = Field(1000, ge=10, le=50000, description="Hard limit on HTTP requests")
    max_duration_seconds: int = Field(3600, ge=60, le=86400, description="Hard timeout in seconds")
    rate_limit_rps: int = Field(10, ge=1, le=100, description="Requests per second limit")
    allow_local_testing: bool = Field(False, description="Allow localhost for test suites")
    auth_headers: Optional[str] = Field(None, description="Custom headers in key: value format or JSON")
    auth_cookies: Optional[str] = Field(None, description="Session cookies in cookie string or JSON format")
    auth_headers_secondary: Optional[str] = Field(None, description="Secondary user/tenant headers for RBAC matrix testing")


class AuditScopeResponse(BaseModel):
    id: str
    scope_type: str
    value: str
    include_subdomains: bool


class AuditResponse(BaseModel):
    """Full status response for an audit."""
    id: str
    name: str
    target_url: str
    status: str
    current_stage: str
    authorization_confirmed: bool
    active_testing_approved: bool
    max_requests: int
    requests_made: int
    max_duration_seconds: int
    rate_limit_rps: int
    created_at: datetime
    updated_at: datetime
    error_message: Optional[str] = None
    pages_count: int = 0
    endpoints_count: int = 0
    findings_count: int = 0
    scopes: List[AuditScopeResponse] = []
    auth_headers: Optional[str] = None
    auth_cookies: Optional[str] = None
    auth_headers_secondary: Optional[str] = None


class AuditApprovalRequest(BaseModel):
    """User authorization to progress from reconnaissance to active testing."""
    approved: bool
    configured_categories: Optional[List[str]] = None


class AuditUpdateRequest(BaseModel):
    """Payload to update an existing audit session."""
    name: Optional[str] = Field(None, description="Updated audit name")
    target_url: Optional[str] = Field(None, description="Updated target URL")
    max_requests: Optional[int] = Field(None, ge=10, le=50000, description="Updated request budget")
    auth_headers: Optional[str] = Field(None, description="Updated auth headers")
    auth_cookies: Optional[str] = Field(None, description="Updated auth cookies")
    auth_headers_secondary: Optional[str] = Field(None, description="Updated secondary auth headers")


class RerunTestsRequest(BaseModel):
    """Payload to selectively re-run security test modules."""
    selected_categories: Optional[List[str]] = Field(None, description="Categories to run (e.g. ['auth', 'idor', 'injection', 'ai'])")
    selected_test_ids: Optional[List[str]] = Field(None, description="Specific test IDs to run")
    clear_previous_findings: bool = Field(True, description="Whether to clear previous findings before re-running")
    resume_from_failed_wave: bool = Field(False, description="Whether to resume directly from the failed wave using existing findings")

