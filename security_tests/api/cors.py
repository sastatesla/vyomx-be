import urllib.parse
import httpx
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)


class CorsMisconfigurationTest(SecurityTest):
    metadata = TestMetadata(
        test_id="api.cors",
        category="headers",
        description="Check for risky Cross-Origin Resource Sharing (CORS) configurations reflecting arbitrary origins.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=2,
        timeout_seconds=15,
        expected_observations=["Arbitrary Origin reflected in Access-Control-Allow-Origin with credentials permitted"],
    )

    EVIL_ORIGIN = "https://evil-attacker.example.com"

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url

            # Probe with external origin
            res = await client.get(
                target,
                headers={"Origin": self.EVIL_ORIGIN},
                timeout=context.http_timeout,
            )

            allow_origin = res.headers.get("access-control-allow-origin", "").strip()
            allow_creds = res.headers.get("access-control-allow-credentials", "").strip().lower()
            requests_made = 1

            # Fallback to OPTIONS preflight probe if GET did not return CORS headers
            if not allow_origin:
                try:
                    options_res = await client.options(
                        target,
                        headers={
                            "Origin": self.EVIL_ORIGIN,
                            "Access-Control-Request-Method": "GET",
                        },
                        timeout=context.http_timeout,
                    )
                    requests_made += 1
                    allow_origin = options_res.headers.get("access-control-allow-origin", "").strip()
                    allow_creds = options_res.headers.get("access-control-allow-credentials", "").strip().lower()
                except Exception:
                    pass

            # Vulnerability 1: Arbitrary origin reflected with credentials: true
            if (allow_origin == self.EVIL_ORIGIN or allow_origin == "null") and allow_creds == "true":
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity="high",
                    confidence="high",
                    title="Critical CORS Misconfiguration (Arbitrary Origin + Credentials)",
                    description=(
                        f"The resource at {target} dynamically reflects arbitrary request Origins "
                        f"({allow_origin}) while allowing credentials (Access-Control-Allow-Credentials: true). "
                        "This enables unauthorized cross-origin reading of authenticated user data."
                    ),
                    remediation="Configure CORS with an explicit whitelist of trusted frontend origins. Never blindly reflect the Origin header when credentials are supported.",
                    affected_url=target,
                    observations=[
                        f"Probed Origin: {self.EVIL_ORIGIN}",
                        f"Access-Control-Allow-Origin returned: {allow_origin}",
                        f"Access-Control-Allow-Credentials returned: {allow_creds}",
                    ],
                    requests_made=requests_made,
                    canary_payload=f"Origin: {self.EVIL_ORIGIN}",
                )

            # Vulnerability 2: Wildcard origin with credentials
            if allow_origin == "*" and allow_creds == "true":
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity="medium",
                    confidence="high",
                    title="Insecure CORS Wildcard with Credentials",
                    description="Endpoint specifies Access-Control-Allow-Origin: * along with Access-Control-Allow-Credentials: true.",
                    remediation="Remove wildcard origin specification when credentials are required.",
                    affected_url=target,
                    observations=["Access-Control-Allow-Origin: * with credentials: true"],
                    requests_made=requests_made,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="negative",
                title="CORS Policy Secure",
                description="Endpoint does not insecurely reflect arbitrary origin headers with credentials.",
                affected_url=target,
                requests_made=requests_made,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="inconclusive",
                title="CORS Test Inconclusive",
                description=f"Error evaluating CORS policy: {str(e)}",
                affected_url=context.target_url,
                requests_made=1,
            )
