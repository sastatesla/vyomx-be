import urllib.parse
import httpx
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)


class ReflectedXSSTest(SecurityTest):
    metadata = TestMetadata(
        test_id="web.xss.reflected",
        category="xss",
        description="Test for reflected cross-site scripting via safe, non-destructive probe canaries.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=3,
        timeout_seconds=15,
        expected_observations=["Canary probe reflected in response body without HTML entity encoding"],
    )

    # Safe probe containing unique characters to verify reflection and escaping
    CANARY_PROBE = "pxss_test_probe_7734\"'<svg/onload=1>"
    BENIGN_CANARY = "pxss_probe_safe"

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url
            parsed = urllib.parse.urlparse(target)
            query_params = urllib.parse.parse_qs(parsed.query)

            # If no query params in target URL, default to injecting 'q' or 'search'
            test_param = "q"
            if query_params:
                test_param = list(query_params.keys())[0]

            # 1. Baseline request
            base_res = await client.get(target, timeout=context.http_timeout)

            # 2. Probe injection request
            params_copy = dict(query_params)
            params_copy[test_param] = [self.CANARY_PROBE]
            new_query = urllib.parse.urlencode(params_copy, doseq=True)
            probe_url = urllib.parse.urlunparse((
                parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, ""
            ))

            probe_res = await client.get(probe_url, timeout=context.http_timeout)

            # 3. Validation: check if the unescaped probe is reflected in HTML body
            if self.CANARY_PROBE in probe_res.text:
                # Find context excerpt
                idx = probe_res.text.find(self.CANARY_PROBE)
                start = max(0, idx - 40)
                end = min(len(probe_res.text), idx + len(self.CANARY_PROBE) + 40)
                excerpt = probe_res.text[start:end]

                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity="high",
                    confidence="confirmed",
                    title=f"Reflected Cross-Site Scripting (XSS) in Parameter '{test_param}'",
                    description=(
                        f"The parameter '{test_param}' at {parsed.path} is reflected directly into the response body "
                        "without proper HTML entity encoding or context-aware escaping."
                    ),
                    remediation="Apply contextual HTML entity encoding (e.g. OWASP Java Encoder or framework template auto-escaping) before rendering user input in HTML.",
                    affected_url=probe_url,
                    evidence={
                        "parameter": test_param,
                        "probe": self.CANARY_PROBE,
                        "reflected_excerpt": excerpt,
                        "status_code": probe_res.status_code,
                    },
                    observations=[f"Unencoded canary reflection found in body: ...{excerpt}..."],
                    requests_made=2,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="not_vulnerable",
                title="Reflected XSS Probe Not Reflected",
                description=f"Canary probe in parameter '{test_param}' was properly escaped or not reflected.",
                affected_url=target,
                requests_made=2,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="error",
                title="XSS Test Execution Error",
                description=str(e),
                affected_url=context.target_url,
                requests_made=1,
            )
