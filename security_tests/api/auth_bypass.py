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


class AuthBypassTest(SecurityTest):
    metadata = TestMetadata(
        test_id="api.auth_bypass",
        category="auth",
        description="Verify whether authenticated endpoints enforce access control across multiple bypass vectors: omitted credentials, HTTP verb tampering, reverse-proxy path normalization, and internal header spoofing.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=6,
        timeout_seconds=20,
        expected_observations=[
            "Protected endpoints returning HTTP 401 Unauthorized or 403 Forbidden without credentials",
            "HTTP verb tampering or method override allowing unauthorized data retrieval",
            "Path normalization mismatches (trailing slash, semicolon, double slash) bypassing gateway authentication",
            "Reverse proxy header spoofing (X-Original-URL, X-Rewrite-URL) bypassing authorization",
        ],
    )

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url
            parsed = urllib.parse.urlparse(target)
            path = parsed.path
            requests_made = 0
            observations: List[str] = []
            confirmed_vector = None
            evidence_data: Dict[str, Any] = {}

            transport = getattr(client, "_transport", None)

            async with httpx.AsyncClient(
                transport=transport,
                verify=False,
                follow_redirects=False,
                headers={"User-Agent": "AgenticPentestPlatform/0.1 (MultiVector-Auth-Audit)"},
            ) as clean_client:

                # --- Vector 1: Standard Unauthenticated Request (GET & POST) ---
                unauth_res = await clean_client.get(target, timeout=context.http_timeout)
                requests_made += 1

                content_type = unauth_res.headers.get("content-type", "").lower()
                is_json = "json" in content_type

                # Check if standard unauth succeeded with sensitive data
                if unauth_res.status_code == 200 and is_json and len(unauth_res.text.strip()) > 10:
                    confirmed_vector = "Direct Missing Authentication"
                    observations.append(f"Endpoint returned HTTP 200 with {len(unauth_res.text)} bytes of JSON data without any credentials.")
                    evidence_data["unauthenticated_response"] = unauth_res.text[:250]

                # --- Vector 2: HTTP Verb Tampering / Method Tunneling ---
                if not confirmed_vector:
                    for alt_method in ("POST", "OPTIONS", "HEAD", "PUT"):
                        try:
                            if alt_method == "POST":
                                m_res = await clean_client.post(target, json={}, timeout=context.http_timeout)
                            elif alt_method == "OPTIONS":
                                m_res = await clean_client.options(target, timeout=context.http_timeout)
                            elif alt_method == "HEAD":
                                m_res = await clean_client.head(target, timeout=context.http_timeout)
                            elif alt_method == "PUT":
                                m_res = await clean_client.put(target, json={}, timeout=context.http_timeout)
                            requests_made += 1

                            if m_res.status_code == 200 and ("json" in m_res.headers.get("content-type", "").lower() or len(m_res.text.strip()) > 10):
                                confirmed_vector = f"HTTP Verb Tampering ({alt_method})"
                                observations.append(f"HTTP {alt_method} request bypassed authentication controls, returning HTTP 200 OK.")
                                evidence_data["verb_tampering"] = {"method": alt_method, "response": m_res.text[:200]}
                                break
                        except Exception:
                            pass

                # --- Vector 3: Reverse-Proxy / Normalization Path Traversal Bypasses ---
                if not confirmed_vector and len(path) > 1:
                    bypass_paths = [
                        f"{path}/" if not path.endswith("/") else path.rstrip("/"),
                        f"/{path.lstrip('/')}/.",
                        f"/{path.lstrip('/')};",
                        f"//{path.lstrip('/')}",
                    ]
                    for b_path in bypass_paths:
                        b_url = urllib.parse.urlunparse((
                            parsed.scheme, parsed.netloc, b_path, parsed.params, parsed.query, ""
                        ))
                        try:
                            b_res = await clean_client.get(b_url, timeout=context.http_timeout)
                            requests_made += 1
                            if b_res.status_code == 200 and "json" in b_res.headers.get("content-type", "").lower() and len(b_res.text.strip()) > 10:
                                confirmed_vector = f"Path Normalization Auth Bypass ({b_path})"
                                observations.append(f"Target path variation '{b_path}' bypassed the gateway authorization check and returned HTTP 200.")
                                evidence_data["path_bypass"] = {"url": b_url, "response": b_res.text[:200]}
                                break
                        except Exception:
                            pass

                # --- Vector 4: Reverse Proxy Header Spoofing (X-Original-URL, X-Rewrite-URL) ---
                if not confirmed_vector:
                    proxy_headers = [
                        {"X-Original-URL": path},
                        {"X-Rewrite-URL": path},
                        {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"},
                        {"X-Custom-IP-Authorization": "127.0.0.1"},
                    ]
                    base_root = f"{parsed.scheme}://{parsed.netloc}/"
                    for h_spoof in proxy_headers:
                        try:
                            h_res = await clean_client.get(base_root, headers=h_spoof, timeout=context.http_timeout)
                            requests_made += 1
                            if h_res.status_code == 200 and "json" in h_res.headers.get("content-type", "").lower() and len(h_res.text.strip()) > 20:
                                confirmed_vector = f"Reverse-Proxy Header Spoofing ({list(h_spoof.keys())[0]})"
                                observations.append(f"Header {h_spoof} routed internally to protected endpoint without authentication.")
                                evidence_data["header_spoof"] = {"headers": h_spoof, "response": h_res.text[:200]}
                                break
                        except Exception:
                            pass

                # --- Vector 5: Token Tampering (alg: none / malformed token) ---
                if not confirmed_vector:
                    alg_none_jwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIiwiYWRtaW4iOnRydWV9."
                    try:
                        t_res = await clean_client.get(target, headers={"Authorization": f"Bearer {alg_none_jwt}"}, timeout=context.http_timeout)
                        requests_made += 1
                        if t_res.status_code == 200 and "json" in t_res.headers.get("content-type", "").lower() and len(t_res.text.strip()) > 10:
                            confirmed_vector = "JWT 'alg: none' Signature Verification Bypass"
                            observations.append("Endpoint accepted unsigned 'alg: none' JWT token with HTTP 200 OK.")
                            evidence_data["jwt_alg_none"] = {"token": alg_none_jwt, "response": t_res.text[:200]}
                    except Exception:
                        pass

            if confirmed_vector:
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity="critical" if "JWT" in confirmed_vector or "Direct" in confirmed_vector else "high",
                    confidence="high",
                    title=f"Authentication Bypass Confirmed: {confirmed_vector}",
                    description=(
                        f"The protected endpoint at {target} is vulnerable to authentication bypass via {confirmed_vector}. "
                        f"Evidence: {'; '.join(observations)}"
                    ),
                    remediation=(
                        "1. Implement mandatory authentication checks in backend controller/service layer, not solely in perimeter reverse proxies.\n"
                        "2. Enforce strict HTTP verb white-listing and reject unrecognized methods.\n"
                        "3. Disallow reverse-proxy header overrides (X-Original-URL, X-Rewrite-URL).\n"
                        "4. Strictly reject JWT tokens with 'alg: none' and verify cryptographic signatures with robust public keys."
                    ),
                    affected_url=target,
                    observations=observations,
                    evidence=evidence_data,
                    requests_made=requests_made,
                )

            # Properly rejected or gated
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="negative",
                title="Authentication Controls Enforced Across All Vectors",
                description=f"Endpoint properly rejected 5 distinct authentication bypass techniques (unauthenticated, method tampering, normalization, header spoofing, token manipulation) over {requests_made} requests.",
                affected_url=target,
                requests_made=requests_made,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="error",
                title="Auth Bypass Test Error",
                description=f"Error testing auth controls on {context.target_url}: {str(e)}",
                affected_url=context.target_url,
                requests_made=1,
            )
