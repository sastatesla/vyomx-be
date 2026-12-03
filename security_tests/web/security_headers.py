import httpx
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)


class SecurityHeadersTest(SecurityTest):
    metadata = TestMetadata(
        test_id="web.security_headers",
        category="headers",
        description="Verify presence and configuration of defense-in-depth HTTP security headers.",
        safety_classification=SafetyClassification.PASSIVE,
        request_budget=1,
        timeout_seconds=10,
        expected_observations=["Missing critical defensive headers (CSP, HSTS, X-Frame-Options)"],
    )

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            res = await client.get(context.target_url, timeout=context.http_timeout)
            headers = {k.lower(): v for k, v in res.headers.items()}

            missing_headers = []
            if "content-security-policy" not in headers:
                missing_headers.append("Content-Security-Policy")
            if "strict-transport-security" not in headers and context.target_url.startswith("https:"):
                missing_headers.append("Strict-Transport-Security")
            if "x-frame-options" not in headers and "content-security-policy" not in headers:
                missing_headers.append("X-Frame-Options")
            if "x-content-type-options" not in headers:
                missing_headers.append("X-Content-Type-Options")

            if missing_headers:
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity="low",
                    confidence="confirmed",
                    title="Missing Defense-in-Depth HTTP Security Headers",
                    description=f"The target server does not send the following defensive security headers: {', '.join(missing_headers)}.",
                    remediation="Configure the web server or reverse proxy to include Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options: nosniff, and X-Frame-Options: DENY.",
                    affected_url=context.target_url,
                    evidence={
                        "missing_headers": missing_headers,
                        "observed_headers": dict(res.headers),
                        "status_code": res.status_code,
                    },
                    observations=[f"Missing headers: {', '.join(missing_headers)}"],
                    requests_made=1,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="not_vulnerable",
                title="Security Headers Verified",
                description="All recommended defensive security headers are configured.",
                affected_url=context.target_url,
                requests_made=1,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="error",
                title="Security Headers Test Error",
                description=str(e),
                affected_url=context.target_url,
                requests_made=1,
            )
