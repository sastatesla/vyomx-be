import re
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


class DevOpsMisconfigurationTest(SecurityTest):
    metadata = TestMetadata(
        test_id="infra.devops_misconfig",
        category="devops",
        description="Audit for DevOps wrong practices: version disclosure banners, dangerous HTTP methods (TRACE), exposed API specs, build artifacts, and debug traces.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=6,
        timeout_seconds=15,
        expected_observations=[
            "Detailed server version banners in Server or X-Powered-By headers",
            "HTTP TRACE method enabled (Cross-Site Tracing / XST risk)",
            "Unauthenticated API documentation (Swagger/OpenAPI) exposing internal schemas",
            "Exposed package.json or container definitions",
        ],
    )

    PROBE_PATHS = [
        ("/openapi.json", ["openapi", "paths", "info"]),
        ("/swagger.json", ["swagger", "paths", "definitions"]),
        ("/api-docs", ["swagger", "openapi", "paths"]),
        ("/package.json", ["name", "dependencies", "version"]),
        ("/actuator/health", ["status", "up"]),
    ]

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url
            parsed = urllib.parse.urlparse(target)
            base_origin = f"{parsed.scheme}://{parsed.netloc}"

            findings_list: List[str] = []
            observations: List[str] = []
            requests_made = 0

            # 1. Inspect Server and X-Powered-By banners for version disclosure
            res = await client.get(target, timeout=context.http_timeout)
            requests_made += 1

            server_header = res.headers.get("server", "").strip()
            powered_by = res.headers.get("x-powered-by", "").strip()

            # Check for version numbers in Server header (e.g., nginx/1.24.0, Apache/2.4.52)
            if server_header and re.search(r'\d+\.\d+', server_header):
                findings_list.append(f"Server version banner exposed: '{server_header}'")
                observations.append(f"Header 'Server: {server_header}' discloses exact web server software and version.")

            if powered_by:
                findings_list.append(f"Backend technology exposed via X-Powered-By: '{powered_by}'")
                observations.append(f"Header 'X-Powered-By: {powered_by}' leaks internal application runtime/framework.")

            # 2. Check for dangerous HTTP TRACE method (XST vulnerability)
            try:
                trace_res = await client.request("TRACE", base_origin, timeout=context.http_timeout)
                requests_made += 1
                if trace_res.status_code == 200 and ("message/http" in trace_res.headers.get("content-type", "") or "trace" in trace_res.text.lower()):
                    findings_list.append("HTTP TRACE method enabled on web server")
                    observations.append("Server responds to HTTP TRACE requests, enabling Cross-Site Tracing (XST) to bypass HttpOnly cookie protections.")
            except Exception:
                pass

            # 3. Check for exposed API specs and DevOps build files
            for path, signatures in self.PROBE_PATHS:
                probe_url = f"{base_origin}{path}"
                try:
                    p_res = await client.get(probe_url, timeout=context.http_timeout)
                    requests_made += 1
                    if p_res.status_code == 200:
                        text_lower = p_res.text.lower()
                        if any(sig in text_lower for sig in signatures):
                            findings_list.append(f"Publicly accessible DevOps/API artifact at {path}")
                            observations.append(f"Endpoint {probe_url} returned HTTP 200 matching signature '{signatures[0]}'.")
                except Exception:
                    pass

            # 4. Check for debug stack trace disclosure on malformed request
            try:
                bad_url = f"{base_origin}/__pentest_nonexistent_debug_test_probe_404__"
                bad_res = await client.get(bad_url, timeout=context.http_timeout)
                requests_made += 1
                body_lower = bad_res.text.lower()
                stack_signatures = ["traceback (most recent call last)", "at module.exports", "at async", "syntaxerror:", "at process.", "nullpointerexception"]
                if any(sig in body_lower for sig in stack_signatures):
                    findings_list.append("Verbose stack trace leaked in error response (DevOps debug mode enabled)")
                    observations.append(f"Server returned full source code stack trace on 404/500 error at {bad_url}.")
            except Exception:
                pass

            if findings_list:
                is_high = any("TRACE" in f or "stack trace" in f or "package.json" in f or "openapi" in f for f in findings_list)
                severity = "high" if is_high else "medium"

                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity=severity,
                    confidence="high",
                    title=f"DevOps & Infrastructure Misconfigurations ({len(findings_list)} issues)",
                    description=(
                        f"The environment exhibits DevOps wrong practices and information leakage: "
                        + "; ".join(findings_list)
                    ),
                    remediation=(
                        "1. Disable granular server version banners (e.g. 'server_tokens off;' in Nginx, disable 'X-Powered-By' in Express/FastAPI).\n"
                        "2. Disable HTTP TRACE/TRACK methods in the reverse proxy.\n"
                        "3. Protect Swagger/OpenAPI specifications with authentication in production/staging.\n"
                        "4. Ensure detailed debug stack traces are disabled in non-local environments."
                    ),
                    affected_url=base_origin,
                    evidence={"misconfigurations": findings_list},
                    observations=observations,
                    requests_made=requests_made,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="negative",
                title="DevOps Security Baseline Passed",
                description="No server version banners, TRACE methods, or unauthenticated build/API artifacts detected.",
                affected_url=base_origin,
                requests_made=requests_made,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="inconclusive",
                title="DevOps Misconfiguration Test Inconclusive",
                description=f"Error during DevOps audit: {str(e)}",
                affected_url=context.target_url,
                requests_made=1,
            )
