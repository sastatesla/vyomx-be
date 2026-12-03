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


class InsecureCookiesTest(SecurityTest):
    metadata = TestMetadata(
        test_id="web.insecure_cookies",
        category="cookies",
        description="Verify whether session and authentication cookies enforce Secure, HttpOnly, and SameSite attributes.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=2,
        timeout_seconds=15,
        expected_observations=[
            "Cookies missing 'Secure' attribute on HTTPS connections",
            "Authentication/session cookies missing 'HttpOnly' attribute (accessible via DOM)",
            "Cookies missing or with permissive 'SameSite' attributes",
        ],
    )

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url
            res = await client.get(target, timeout=context.http_timeout)
            
            set_cookie_headers = res.headers.get_list("set-cookie")
            if not set_cookie_headers and "set-cookie" in res.headers:
                set_cookie_headers = [res.headers["set-cookie"]]

            if not set_cookie_headers:
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="negative",
                    title="No Set-Cookie Headers Emitted",
                    description=f"Endpoint {target} did not emit any Set-Cookie headers on GET request.",
                    affected_url=target,
                    requests_made=1,
                )

            issues = []
            observations = []

            for raw_cookie in set_cookie_headers:
                parts = [p.strip() for p in raw_cookie.split(";")]
                name_val = parts[0]
                cookie_name = name_val.split("=")[0].strip()
                attributes = {p.split("=")[0].strip().lower(): (p.split("=")[1].strip() if "=" in p else True) for p in parts[1:]}

                is_session = any(k in cookie_name.lower() for k in ("session", "token", "auth", "jwt", "id", "sid", "user", "gz_"))

                # 1. Check HttpOnly
                if is_session and "httponly" not in attributes:
                    issues.append(f"Cookie '{cookie_name}' lacks HttpOnly attribute (vulnerable to XSS theft)")
                    observations.append(f"Cookie '{cookie_name}' is marked without HttpOnly flag.")

                # 2. Check Secure
                if target.startswith("https://") and "secure" not in attributes:
                    issues.append(f"Cookie '{cookie_name}' lacks Secure attribute on HTTPS")
                    observations.append(f"Cookie '{cookie_name}' can be transmitted across plaintext HTTP.")

                # 3. Check SameSite
                if "samesite" not in attributes:
                    issues.append(f"Cookie '{cookie_name}' lacks SameSite attribute (CSRF risk)")
                    observations.append(f"Cookie '{cookie_name}' does not specify SameSite protection.")
                elif str(attributes.get("samesite", "")).lower() == "none" and "secure" not in attributes:
                    issues.append(f"Cookie '{cookie_name}' has SameSite=None without Secure flag")
                    observations.append(f"Cookie '{cookie_name}' specifies SameSite=None without Secure.")

            if issues:
                severity = "medium" if any("HttpOnly" in i or "Secure" in i for i in issues) else "low"
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity=severity,
                    confidence="high",
                    title=f"Insecure Cookie Configuration ({len(issues)} flags missing)",
                    description=(
                        f"Cookies emitted by {target} are missing critical security attributes: "
                        + "; ".join(issues)
                    ),
                    remediation=(
                        "1. Add 'Secure' attribute to all cookies delivered over HTTPS.\n"
                        "2. Add 'HttpOnly' attribute to all session, authentication, and token cookies.\n"
                        "3. Add 'SameSite=Lax' or 'SameSite=Strict' to mitigate Cross-Site Request Forgery."
                    ),
                    affected_url=target,
                    evidence={"cookie_issues": issues, "raw_cookies": set_cookie_headers},
                    observations=observations,
                    requests_made=1,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="negative",
                title="Cookie Security Attributes Enforced",
                description="Cookies properly specify Secure, HttpOnly, and SameSite attributes.",
                affected_url=target,
                requests_made=1,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="inconclusive",
                title="Cookie Audit Inconclusive",
                description=f"Error evaluating cookies: {str(e)}",
                affected_url=context.target_url,
                requests_made=1,
            )
