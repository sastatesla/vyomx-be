import urllib.parse
import httpx
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)


class ErrorBasedSQLiTest(SecurityTest):
    metadata = TestMetadata(
        test_id="web.sqli.error",
        category="sqli",
        description="Detect error-based SQL injection indicators through benign quote pairing and syntax anomalies.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=3,
        timeout_seconds=15,
        expected_observations=["Database syntax error returned on unmatched quote"],
    )

    SQL_ERROR_SIGNATURES = [
        "syntax error",
        "sql syntax",
        "unclosed quotation mark",
        "ora-",
        "pg_query",
        "sqlite3.operationalerror",
        "mysql_fetch",
        "sql_syntax_error",
    ]

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url
            parsed = urllib.parse.urlparse(target)
            query_params = urllib.parse.parse_qs(parsed.query)

            test_param = list(query_params.keys())[0] if query_params else "category"

            # 1. Baseline request
            base_res = await client.get(target, timeout=context.http_timeout)

            # 2. Single quote anomaly request: '
            params_single = dict(query_params)
            params_single[test_param] = [f"{params_single.get(test_param, [''])[0]}'"]
            url_single = urllib.parse.urlunparse((
                parsed.scheme, parsed.netloc, parsed.path, parsed.params,
                urllib.parse.urlencode(params_single, doseq=True), ""
            ))
            res_single = await client.get(url_single, timeout=context.http_timeout)

            # 3. Check for SQL error signatures or 500 error difference
            body_lower = res_single.text.lower()
            found_signature = next((sig for sig in self.SQL_ERROR_SIGNATURES if sig in body_lower), None)

            if found_signature or (res_single.status_code == 500 and base_res.status_code == 200):
                excerpt = res_single.text[:200]
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity="critical",
                    confidence="high",
                    title=f"Potential Error-Based SQL Injection in Parameter '{test_param}'",
                    description=(
                        f"Injecting an unescaped single quote into parameter '{test_param}' caused an internal server error "
                        f"or revealed database syntax error signatures ({found_signature or 'HTTP 500 error anomaly'})."
                    ),
                    remediation="Use parameterized queries (prepared statements) or an ORM with parameter binding. Never concatenate user inputs directly into SQL queries.",
                    affected_url=url_single,
                    evidence={
                        "parameter": test_param,
                        "signature_matched": found_signature,
                        "baseline_status": base_res.status_code,
                        "injected_status": res_single.status_code,
                        "response_excerpt": excerpt,
                    },
                    observations=[f"Database syntax anomaly detected on quote injection: '{found_signature or 'HTTP 500'}'"],
                    requests_made=2,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="not_vulnerable",
                title="No SQL Error Indicators",
                description=f"Single-quote injection on parameter '{test_param}' did not trigger database error signatures.",
                affected_url=target,
                requests_made=2,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="error",
                title="SQLi Test Error",
                description=str(e),
                affected_url=context.target_url,
                requests_made=1,
            )
