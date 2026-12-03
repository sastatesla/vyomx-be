import json
import urllib.parse
import httpx
from typing import List, Dict, Any
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)
from backend.core.crawler import parse_auth_headers


class RBACMatrixTest(SecurityTest):
    metadata = TestMetadata(
        test_id="api.rbac_matrix",
        category="rbac",
        description="Verify Role-Based Access Control (RBAC) and multi-tenant isolation by replaying private tenant endpoints with secondary user/tenant credentials.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=3,
        timeout_seconds=15,
        expected_observations=[
            "Secondary tenant token receives HTTP 200 with another tenant's private entity records",
            "Privilege escalation on administrative or tenant-scoped API mutations",
        ],
    )

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url
            sec_headers_str = context.parameters.get("auth_headers_secondary")

            if not sec_headers_str:
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="inconclusive",
                    title="RBAC Matrix Test Requires Secondary Auth Context",
                    description=(
                        "To test cross-tenant isolation and horizontal privilege escalation, provide a secondary user/tenant token "
                        "(Secondary Auth Headers) in the audit configuration."
                    ),
                    affected_url=target,
                    requests_made=0,
                )

            # Parse secondary tenant headers
            sec_headers = parse_auth_headers(sec_headers_str)
            sec_all_headers = {"User-Agent": "AgenticPentestPlatform/0.1 (RBAC-Audit-Tenant2)"}
            sec_all_headers.update(sec_headers)

            transport = getattr(client, "_transport", None)

            # 1. Baseline request with primary tenant (User A)
            base_res = await client.get(target, timeout=context.http_timeout)
            
            # 2. Replay request with secondary tenant (User B)
            async with httpx.AsyncClient(
                transport=transport,
                verify=False,
                follow_redirects=False,
                headers=sec_all_headers,
            ) as sec_client:
                sec_res = await sec_client.get(target, timeout=context.http_timeout)

            # Evaluation
            # If Primary Tenant has access (HTTP 200)
            if base_res.status_code == 200:
                # If Secondary Tenant correctly received 401, 403 Forbidden, or 404 Not Found
                if sec_res.status_code in (401, 403, 404):
                    return TestExecutionResult(
                        test_id=self.metadata.test_id,
                        status="negative",
                        title="Cross-Tenant RBAC Isolation Enforced",
                        description=(
                            f"Endpoint {target} properly denied access to secondary tenant credentials "
                            f"with HTTP {sec_res.status_code}."
                        ),
                        affected_url=target,
                        requests_made=2,
                    )

                # If Secondary Tenant ALSO received HTTP 200 with data on private entity route
                is_json = "json" in sec_res.headers.get("content-type", "").lower()
                if sec_res.status_code == 200 and (is_json or len(sec_res.text) > 20):
                    excerpt = sec_res.text[:250]
                    return TestExecutionResult(
                        test_id=self.metadata.test_id,
                        status="confirmed",
                        severity="critical",
                        confidence="confirmed",
                        title="Critical Cross-Tenant Isolation Breach (BFLA / Horizontal Privilege Escalation)",
                        description=(
                            f"The endpoint at {target} returned HTTP 200 with private entity records when accessed "
                            "using an unrelated secondary tenant's authorization credentials. Tenant data isolation is not enforced."
                        ),
                        remediation=(
                            "1. Enforce strict tenant-scoped database queries (e.g., SELECT * FROM items WHERE id = :id AND tenant_id = :session_tenant_id).\n"
                            "2. Never rely on client-supplied IDs without verifying ownership against the authenticated session token.\n"
                            "3. Return HTTP 404 Not Found or HTTP 403 Forbidden when an entity belongs to a different tenant."
                        ),
                        affected_url=target,
                        evidence={
                            "primary_status": base_res.status_code,
                            "secondary_status": sec_res.status_code,
                            "leaked_payload_excerpt": excerpt,
                        },
                        observations=[
                            f"Primary tenant (User A) succeeded with HTTP 200 OK",
                            f"Secondary tenant (User B) also succeeded with HTTP 200 OK accessing User A's resource",
                            f"Response payload excerpt: {excerpt}...",
                        ],
                        requests_made=2,
                    )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="inconclusive",
                title="RBAC Replay Inconclusive",
                description=f"Primary tenant returned HTTP {base_res.status_code}; secondary returned HTTP {sec_res.status_code}.",
                affected_url=target,
                requests_made=2,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="inconclusive",
                title="RBAC Matrix Test Failed",
                description=f"Error during RBAC matrix evaluation: {str(e)}",
                affected_url=context.target_url,
                requests_made=1,
            )
