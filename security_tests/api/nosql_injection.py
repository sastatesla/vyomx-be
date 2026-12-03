import re
import urllib.parse
from typing import List, Dict, Any
import httpx
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)


class NoSQLInjectionTest(SecurityTest):
    metadata = TestMetadata(
        test_id="api.nosql_injection",
        category="injection",
        description="Verify whether JSON API endpoints are vulnerable to MongoDB / NoSQL operator injection ($ne, $gt, $regex) leading to authentication bypass or unauthorized data exposure.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=4,
        timeout_seconds=15,
        expected_observations=[
            "JSON API evaluating NoSQL query operators ($ne, $gt) instead of treating them as literal strings",
            "Bulk data exposure or authentication bypass when submitting {'$ne': null} in JSON parameters",
        ],
    )

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url
            requests_made = 0
            observations: List[str] = []

            # 1. Baseline Request
            base_res = await client.get(target, timeout=context.http_timeout)
            requests_made += 1
            base_len = len(base_res.text.strip())

            # 2. JSON Body NoSQL Operator Probes
            # Common parameters in document stores: id, _id, email, username, user, company, companyId, tenant, status
            nosql_probes = [
                {"id": {"$ne": None}, "status": {"$ne": ""}},
                {"_id": {"$ne": None}},
                {"companyId": {"$ne": None}},
                {"email": {"$ne": ""}, "password": {"$ne": ""}},
                {"query": {"$ne": ""}},
            ]

            is_vulnerable = False
            vulnerable_probe = None
            evidence_snippet = ""

            for probe in nosql_probes:
                try:
                    probe_res = await client.post(target, json=probe, timeout=context.http_timeout)
                    requests_made += 1

                    # Check if endpoint accepted probe and returned HTTP 200 with JSON records
                    if probe_res.status_code == 200:
                        content_type = probe_res.headers.get("content-type", "").lower()
                        if "json" in content_type:
                            text_resp = probe_res.text.strip()
                            # If baseline failed (e.g. 400/401/404) or probe returned significantly more data / array of records
                            if (base_res.status_code in (400, 401, 403, 404, 422) and len(text_resp) > 20) or (
                                text_resp.startswith("[") and not base_res.text.strip().startswith("[")
                            ) or (len(text_resp) > base_len + 150):
                                is_vulnerable = True
                                vulnerable_probe = probe
                                evidence_snippet = text_resp[:250]
                                observations.append(
                                    f"NoSQL payload {probe} caused endpoint to return HTTP 200 with {len(text_resp)} bytes of JSON data (baseline returned HTTP {base_res.status_code})."
                                )
                                break
                except Exception:
                    pass

            # 3. Query string NoSQL operator injection: ?id[$ne]=null or ?filter[$gt]=
            if not is_vulnerable and "?" in target:
                parsed = urllib.parse.urlparse(target)
                q_params = urllib.parse.parse_qs(parsed.query)
                for qk in list(q_params.keys())[:2]:
                    alt_query = dict(q_params)
                    alt_query[f"{qk}[$ne]"] = ["null"]
                    alt_url = urllib.parse.urlunparse((
                        parsed.scheme, parsed.netloc, parsed.path, parsed.params,
                        urllib.parse.urlencode(alt_query, doseq=True), ""
                    ))
                    try:
                        q_res = await client.get(alt_url, timeout=context.http_timeout)
                        requests_made += 1
                        if q_res.status_code == 200 and "json" in q_res.headers.get("content-type", "").lower():
                            if len(q_res.text) > base_len + 100:
                                is_vulnerable = True
                                vulnerable_probe = f"{qk}[$ne]=null"
                                evidence_snippet = q_res.text[:250]
                                observations.append(f"Query parameter NoSQL operator {qk}[$ne]=null successfully executed with HTTP 200.")
                                break
                    except Exception:
                        pass

            if is_vulnerable:
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity="critical",
                    confidence="high",
                    title="Critical NoSQL / MongoDB Operator Injection",
                    description=(
                        f"The API endpoint at {target} is vulnerable to NoSQL operator injection. "
                        f"Supplying MongoDB conditional operators such as {vulnerable_probe} allowed arbitrary data query execution without input sanitization."
                    ),
                    remediation=(
                        "1. Sanitize all incoming JSON payloads to disallow keys beginning with '$'.\n"
                        "2. In Express/Node.js, use 'express-mongo-sanitize' middleware to strip '$' operators.\n"
                        "3. Enforce strict schema validation using Zod, Pydantic, or Joi to ensure parameters are primitive strings or numbers, never objects."
                    ),
                    affected_url=target,
                    observations=observations,
                    evidence={"payload": vulnerable_probe, "sample_response": evidence_snippet},
                    requests_made=requests_made,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="negative",
                title="NoSQL Injection Controls Enforced",
                description="Endpoint rejected NoSQL operators or properly sanitized query parameters.",
                affected_url=target,
                requests_made=requests_made,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="error",
                title="NoSQL Injection Test Error",
                description=f"Error evaluating NoSQL injection on {context.target_url}: {str(e)}",
                affected_url=context.target_url,
                requests_made=1,
            )
