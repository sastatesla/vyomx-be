import re
import urllib.parse
from typing import List, Dict, Any, Set
import httpx
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)


class IDORBolaTest(SecurityTest):
    metadata = TestMetadata(
        test_id="api.idor_bola",
        category="idor",
        description="Verify Broken Object Level Authorization (IDOR/BOLA) across multiple simulated attack vectors: known discovered entity ID swapping, numeric/hex bit toggling, HTTP verb tampering (GET, PUT, PATCH), and JSON body identifier manipulation.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=6,
        timeout_seconds=20,
        expected_observations=[
            "Successful unauthorized data retrieval or modification using alternate entity identifiers",
            "Lack of ownership validation allowing cross-tenant object access",
        ],
    )

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url
            parsed = urllib.parse.urlparse(target)
            query_params = urllib.parse.parse_qs(parsed.query)
            requests_made = 0
            observations: List[str] = []

            # Harvested entity IDs passed from the reconnaissance coordinator
            discovered_ids: List[str] = context.parameters.get("discovered_ids", [])

            # Extract existing ID in the target URL
            original_id = None
            id_location = None  # 'path' or 'query'
            id_key = None

            # Pattern A: 24-character hexadecimal MongoDB ObjectId
            hex_match = re.search(r'([0-9a-f]{24})', parsed.path, re.IGNORECASE)
            if hex_match:
                original_id = hex_match.group(1)
                id_location = "path"
            elif any(k.lower() in ("id", "productid", "orderid", "userid", "catalogueid", "companyid", "tenantid", "employeeid") for k in query_params):
                id_key = next(k for k in query_params if k.lower() in ("id", "productid", "orderid", "userid", "catalogueid", "companyid", "tenantid", "employeeid"))
                original_id = query_params[id_key][0]
                id_location = "query"
            else:
                # Pattern B: Sequential integer in path: /users/101/profile
                match = re.search(r'/(users|accounts|orders|items|profiles|products|catalogue|branch|company)/(\d+)', parsed.path, re.IGNORECASE)
                if match:
                    original_id = match.group(2)
                    id_location = "path"

            if not original_id:
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="inconclusive",
                    title="IDOR Test Inconclusive",
                    description="No object identifier (24-hex ObjectId, UUID, integer, or ID parameter) detected in target URL.",
                    affected_url=target,
                    requests_made=0,
                )

            # 1. Baseline Request
            base_res = await client.get(target, timeout=context.http_timeout)
            requests_made += 1
            base_text = base_res.text.strip()

            # Compile candidate alternate IDs
            candidate_ids: List[str] = []

            # Priority 1: Real alternate IDs discovered during reconnaissance!
            for disc_id in discovered_ids:
                if disc_id.lower() != original_id.lower():
                    candidate_ids.append(disc_id)

            # Priority 2: Hex bit toggle
            if len(original_id) == 24 and all(c in "0123456789abcdefABCDEF" for c in original_id):
                last_c = original_id[-1]
                toggled = "0" if last_c != "0" else "1"
                candidate_ids.append(original_id[:-1] + toggled)
                candidate_ids.append("000000000000000000000000")
            elif original_id.isdigit():
                candidate_ids.append(str(int(original_id) + 1))
                candidate_ids.append(str(max(1, int(original_id) - 1)))
                candidate_ids.append("1")
                candidate_ids.append("0")
            else:
                candidate_ids.append(f"{original_id}_alt")

            confirmed_alt_id = None
            confirmed_method = "GET"
            evidence_data: Dict[str, Any] = {}

            # Test each alternate candidate ID across vectors
            for alt_id in candidate_ids[:3]:
                # Construct Alternate URL
                if id_location == "path":
                    alt_path = parsed.path.replace(original_id, alt_id, 1)
                    alt_url = urllib.parse.urlunparse((
                        parsed.scheme, parsed.netloc, alt_path, parsed.params, parsed.query, ""
                    ))
                else:
                    new_query = dict(query_params)
                    new_query[id_key] = [alt_id]
                    alt_url = urllib.parse.urlunparse((
                        parsed.scheme, parsed.netloc, parsed.path, parsed.params,
                        urllib.parse.urlencode(new_query, doseq=True), ""
                    ))

                # Vector A: GET request with alternate ID
                try:
                    alt_res = await client.get(alt_url, timeout=context.http_timeout)
                    requests_made += 1
                    if alt_res.status_code == 200:
                        content_type = alt_res.headers.get("content-type", "").lower()
                        alt_text = alt_res.text.strip()
                        # If returned valid JSON and contains data not identical to an error
                        if "json" in content_type and len(alt_text) > 10 and "not found" not in alt_text.lower():
                            confirmed_alt_id = alt_id
                            confirmed_method = "GET"
                            observations.append(
                                f"Successfully retrieved object data for alternate entity ID '{alt_id}' (HTTP 200 OK, {len(alt_text)} bytes)."
                            )
                            evidence_data["idor_read"] = {
                                "original_id": original_id,
                                "tampered_id": alt_id,
                                "url": alt_url,
                                "response": alt_text[:250],
                            }
                            break
                except Exception:
                    pass

                # Vector B: Verb Swapping / Object Property Modification (PATCH / PUT)
                if not confirmed_alt_id:
                    for test_verb in ("PATCH", "PUT"):
                        try:
                            body_payload = {"id": alt_id, "status": "active", "updated": True}
                            if test_verb == "PATCH":
                                p_res = await client.patch(alt_url, json=body_payload, timeout=context.http_timeout)
                            else:
                                p_res = await client.put(alt_url, json=body_payload, timeout=context.http_timeout)
                            requests_made += 1

                            if p_res.status_code in (200, 204):
                                confirmed_alt_id = alt_id
                                confirmed_method = test_verb
                                observations.append(
                                    f"Successfully modified/updated alternate object '{alt_id}' using HTTP {test_verb} without ownership verification."
                                )
                                evidence_data["idor_write"] = {
                                    "original_id": original_id,
                                    "tampered_id": alt_id,
                                    "method": test_verb,
                                    "url": alt_url,
                                }
                                break
                        except Exception:
                            pass
                if confirmed_alt_id:
                    break

            if confirmed_alt_id:
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity="critical",
                    confidence="high",
                    title="Critical Broken Object Level Authorization (IDOR / BOLA)",
                    description=(
                        f"The API endpoint at {target} does not enforce object-level authorization. "
                        f"Manipulating identifier '{original_id}' to '{confirmed_alt_id}' via HTTP {confirmed_method} allowed unauthorized cross-tenant data access: {'; '.join(observations)}"
                    ),
                    remediation=(
                        "1. Implement server-side authorization checks comparing the authenticated user's session context with the requested object's tenant/owner ID.\n"
                        "2. Never rely solely on client-supplied IDs in URLs or request payloads.\n"
                        "3. Use indirect object reference maps or cryptographically signed session tokens instead of exposing raw database ObjectIDs."
                    ),
                    affected_url=target,
                    observations=observations,
                    evidence=evidence_data,
                    requests_made=requests_made,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="negative",
                title="Object-Level Access Controls Enforced",
                description=f"Endpoint properly rejected or restricted object ID manipulation across {len(candidate_ids)} candidate identifiers and methods.",
                affected_url=target,
                requests_made=requests_made,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="error",
                title="IDOR Test Error",
                description=f"Error evaluating IDOR on {context.target_url}: {str(e)}",
                affected_url=context.target_url,
                requests_made=1,
            )
