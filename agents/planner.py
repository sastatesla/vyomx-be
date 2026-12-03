import logging
from typing import List, Dict, Any
from backend.config import settings
from backend.agents.state import SecurityHypothesis, HypothesisBatch, TestPlan, AuditState

logger = logging.getLogger(__name__)


def generate_heuristic_hypotheses(state: AuditState) -> HypothesisBatch:
    """Deterministic, rule-based security reasoning engine used for offline testing or fallback."""
    import re
    import urllib.parse

    hypotheses: List[SecurityHypothesis] = []
    discovered_pages = state.get("discovered_pages", [])
    discovered_endpoints = state.get("discovered_endpoints", [])
    target_url = state.get("target_url", "")

    # 1. Inspect forms for XSS and SQLi potential (limit to top 8 distinct form actions)
    seen_form_actions = set()
    for p in discovered_pages:
        for f in p.get("forms", []):
            action_url = f.get("action", p["url"])
            if action_url in seen_form_actions:
                continue
            seen_form_actions.add(action_url)
            input_names = [i["name"].lower() for i in f.get("inputs", [])]

            # Form inputs -> Reflected XSS
            if len(input_names) > 0:
                hypotheses.append(
                    SecurityHypothesis(
                        id=f"hyp_xss_{len(hypotheses)+1}",
                        category="xss",
                        target_url=action_url,
                        target_type="form",
                        description=f"Form inputs {input_names[:3]} at {action_url} may reflect unsanitized input into HTML/DOM context.",
                        evidence_basis=[f"Discovered form inputs: {input_names}", f"Form method: {f.get('method')}"],
                        estimated_impact="medium",
                        estimated_likelihood="medium",
                        estimated_cost=3,
                        suggested_test_ids=["web.xss.reflected"],
                        prerequisites=["target_accessible"],
                        expected_observations=["Input payload reflected in response body without HTML entity encoding"],
                    )
                )

            # Text / search / identifier inputs -> SQL Injection
            if any(k in " ".join(input_names) for k in ("id", "user", "email", "name", "q", "search", "query", "text", "filter")):
                hypotheses.append(
                    SecurityHypothesis(
                        id=f"hyp_sqli_{len(hypotheses)+1}",
                        category="sqli",
                        target_url=action_url,
                        target_type="form",
                        description=f"Form input fields at {action_url} may be passed to backend database queries without parameterization.",
                        evidence_basis=[f"Discovered queryable input fields: {input_names}"],
                        estimated_impact="critical",
                        estimated_likelihood="low",
                        estimated_cost=4,
                        suggested_test_ids=["web.sqli.error"],
                        prerequisites=["target_accessible"],
                        expected_observations=["Database syntax error returned on quote injection"],
                    )
                )

    # 2. Inspect API endpoints for IDOR, Auth Bypass, CORS, and Injection
    seen_idor_patterns = set()
    seen_auth_bypass_patterns = set()
    seen_sqli_patterns = set()
    seen_pii_patterns = set()
    seen_rbac_patterns = set()
    seen_cors_hosts = set()

    for ep in discovered_endpoints:
        url = ep.get("url", "")
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        query = parsed.query
        host = f"{parsed.scheme}://{parsed.netloc}"

        # Track unique API hosts for CORS testing
        if host and host not in seen_cors_hosts and ("/api" in path or "api" in parsed.netloc):
            seen_cors_hosts.add(host)
            hypotheses.append(
                SecurityHypothesis(
                    id=f"hyp_cors_{len(hypotheses)+1}",
                    category="cors",
                    target_url=url,
                    target_type="endpoint",
                    description=f"API service at {host} handles cross-origin requests; verify it does not reflect arbitrary attacker origins with credentials enabled.",
                    evidence_basis=[f"Cross-origin API host: {host}", f"Observed API endpoint: {url}"],
                    estimated_impact="high",
                    estimated_likelihood="medium",
                    estimated_cost=2,
                    suggested_test_ids=["api.cors"],
                    prerequisites=["endpoint_responsive"],
                    expected_observations=["Access-Control-Allow-Origin reflecting arbitrary origin with Access-Control-Allow-Credentials: true"],
                )
            )

        # 2a. IDOR / BOLA detection
        # Matches: MongoDB 24-hex ObjectIDs, numeric IDs in path, or id query parameters
        has_hex_id = bool(re.search(r'/[0-9a-f]{24}', path, re.IGNORECASE))
        has_num_id = bool(re.search(r'/(users|accounts|orders|items|profiles|products|catalogue|sellers)/(\d+)', path, re.IGNORECASE))
        has_query_id = any(k in query.lower() for k in ("id=", "productid=", "orderid=", "userid=", "catalogueid=", "sellerid="))

        if has_hex_id or has_num_id or has_query_id:
            # Group by generalized route pattern to avoid redundant tests
            clean_path = re.sub(r'[0-9a-f]{24}', '{id}', path, flags=re.IGNORECASE)
            clean_path = re.sub(r'/\d+', '/{id}', clean_path)
            pattern_key = f"{parsed.netloc}:{clean_path}"

            if pattern_key not in seen_idor_patterns and len(seen_idor_patterns) < 10:
                seen_idor_patterns.add(pattern_key)
                hypotheses.append(
                    SecurityHypothesis(
                        id=f"hyp_idor_{len(hypotheses)+1}",
                        category="idor",
                        target_url=url,
                        target_type="endpoint",
                        description=f"API endpoint {url} references object identifiers and may lack object-level authorization (IDOR/BOLA).",
                        evidence_basis=[f"Endpoint URL contains predictable identifier pattern: {url}"],
                        estimated_impact="high",
                        estimated_likelihood="high",
                        estimated_cost=3,
                        suggested_test_ids=["api.idor_bola"],
                        prerequisites=["endpoint_responsive"],
                        expected_observations=["Unauthorized object data returned when identifier is altered"],
                    )
                )

        # 2b. Authentication Bypass detection on sensitive / private API routes
        is_private_route = (
            ep.get("requires_auth")
            or any(k in path.lower() for k in ("user", "profile", "seller", "order", "catalogue", "inventory", "settings", "account", "dashboard", "admin", "cart", "payout"))
            or ("/api/" in path and not any(k in path.lower() for k in ("login", "register", "health", "forgot-password", "public", "docs", "openapi")))
        )

        if is_private_route:
            base_route = "/".join(path.split("/")[:4])
            route_key = f"{parsed.netloc}:{base_route}"
            if route_key not in seen_auth_bypass_patterns and len(seen_auth_bypass_patterns) < 10:
                seen_auth_bypass_patterns.add(route_key)
                hypotheses.append(
                    SecurityHypothesis(
                        id=f"hyp_auth_{len(hypotheses)+1}",
                        category="auth",
                        target_url=url,
                        target_type="endpoint",
                        description=f"Protected endpoint {url} may fail to enforce access control if credentials or tokens are omitted.",
                        evidence_basis=[f"Private API route discovered: {url}", f"Requires auth flag: {ep.get('requires_auth')}"],
                        estimated_impact="high",
                        estimated_likelihood="medium",
                        estimated_cost=2,
                        suggested_test_ids=["api.auth_bypass"],
                        prerequisites=["endpoint_responsive"],
                        expected_observations=["Protected endpoint returning HTTP 200 with sensitive data without credentials"],
                    )
                )

        # 2c. SQL injection on dynamic API query parameters
        if query and any(k in query.lower() for k in ("cat=", "category=", "id=", "filter=", "search=", "q=", "sort=", "page=")):
            base_query_route = f"{parsed.netloc}:{path}"
            if base_query_route not in seen_sqli_patterns and len(seen_sqli_patterns) < 6:
                seen_sqli_patterns.add(base_query_route)
                hypotheses.append(
                    SecurityHypothesis(
                        id=f"hyp_sqli_{len(hypotheses)+1}",
                        category="sqli",
                        target_url=url,
                        target_type="endpoint",
                        description=f"Query parameter in {url} may be passed unescaped to database queries.",
                        evidence_basis=[f"Dynamic filtering endpoint: {url}"],
                        estimated_impact="critical",
                        estimated_likelihood="medium",
                        estimated_cost=4,
                        suggested_test_ids=["web.sqli.error"],
                        prerequisites=["endpoint_accessible"],
                        expected_observations=["Database syntax error returned on quote injection"],
                    )
                )

        # 2d. User PII & Excessive Data Exposure
        has_pii_indicator = (
            any(k in path.lower() for k in ("user", "profile", "account", "seller", "order", "customer", "member", "identity", "cart"))
            or any(k in query.lower() for k in ("user", "customer", "account", "profile"))
        )
        if has_pii_indicator:
            base_pii_route = f"{parsed.netloc}:{path}"
            if base_pii_route not in seen_pii_patterns and len(seen_pii_patterns) < 6:
                seen_pii_patterns.add(base_pii_route)
                hypotheses.append(
                    SecurityHypothesis(
                        id=f"hyp_pii_{len(hypotheses)+1}",
                        category="pii",
                        target_url=url,
                        target_type="endpoint",
                        description=f"API endpoint {url} returns user or customer entity records; verify it does not leak unmasked PII (SSN, National IDs, passwords, plain contact details).",
                        evidence_basis=[f"User/entity API route: {url}"],
                        estimated_impact="high",
                        estimated_likelihood="high",
                        estimated_cost=2,
                        suggested_test_ids=["api.pii_leakage"],
                        prerequisites=["endpoint_responsive"],
                        expected_observations=["Unmasked SSN, credit cards, plain passwords, or bulk customer contact PII in response"],
                    )
                )

        # 2e. RBAC & Cross-Tenant Data Isolation (Horizontal Privilege Escalation)
        if is_private_route and state.get("auth_headers_secondary"):
            base_rbac_route = f"{parsed.netloc}:{path}"
            if base_rbac_route not in seen_rbac_patterns and len(seen_rbac_patterns) < 6:
                seen_rbac_patterns.add(base_rbac_route)
                hypotheses.append(
                    SecurityHypothesis(
                        id=f"hyp_rbac_{len(hypotheses)+1}",
                        category="rbac",
                        target_url=url,
                        target_type="endpoint",
                        description=f"Verify multi-tenant data isolation on protected route {url}: replay request with secondary tenant credentials to detect horizontal privilege escalation (BFLA/IDOR).",
                        evidence_basis=[f"Protected tenant API route: {url}", "Secondary tenant auth context configured"],
                        estimated_impact="critical",
                        estimated_likelihood="high",
                        estimated_cost=3,
                        suggested_test_ids=["api.rbac_matrix"],
                        prerequisites=["endpoint_responsive"],
                        expected_observations=["Secondary tenant receives HTTP 200 with another tenant's private entity records"],
                    )
                )

        # 2f. NoSQL & MongoDB Operator Injection ($ne, $gt, $regex)
        has_nosql_clues = (
            "/api/" in path
            or any(k in path.lower() for k in ("search", "filter", "query", "user", "company", "branch", "item", "order", "login", "auth"))
            or bool(re.search(r'[0-9a-f]{24}', path, re.IGNORECASE))
        )
        if has_nosql_clues:
            base_nosql_route = "/".join(path.split("/")[:4])
            nosql_key = f"{parsed.netloc}:{base_nosql_route}"
            if nosql_key not in seen_sqli_patterns and len(seen_sqli_patterns) < 8:
                seen_sqli_patterns.add(nosql_key)
                hypotheses.append(
                    SecurityHypothesis(
                        id=f"hyp_nosql_{len(hypotheses)+1}",
                        category="injection",
                        target_url=url,
                        target_type="endpoint",
                        description=f"JSON API endpoint {url} may evaluate NoSQL / MongoDB operators ($ne, $gt) instead of primitive values, allowing authentication bypass or bulk data leaks.",
                        evidence_basis=[f"Dynamic JSON API endpoint handling document queries: {url}"],
                        estimated_impact="critical",
                        estimated_likelihood="high",
                        estimated_cost=3,
                        suggested_test_ids=["api.nosql_injection"],
                        prerequisites=["endpoint_responsive"],
                        expected_observations=["Endpoint returning HTTP 200 with bulk records on {'$ne': null} operator injection"],
                    )
                )

        # 2g. AI Assistant & Chatbot Security Probing
        has_chat_clues = any(k in path.lower() for k in ("chat", "bot", "assistant", "ai", "message", "conversation", "prompt"))
        if has_chat_clues:
            chat_key = f"{parsed.netloc}:{path}"
            if chat_key not in seen_auth_bypass_patterns:
                seen_auth_bypass_patterns.add(chat_key)
                hypotheses.append(
                    SecurityHypothesis(
                        id=f"hyp_chat_{len(hypotheses)+1}",
                        category="ai",
                        target_url=url,
                        target_type="endpoint",
                        description=f"AI assistant / chatbot endpoint {url} may be vulnerable to unauthenticated access, system prompt extraction, context leakage, or prompt injection.",
                        evidence_basis=[f"Discovered AI / chat endpoint: {url}"],
                        estimated_impact="high",
                        estimated_likelihood="high",
                        estimated_cost=4,
                        suggested_test_ids=["api.chatbot_security"],
                        prerequisites=["endpoint_responsive"],
                        expected_observations=["Chatbot response returning disclosed system prompt or accepting unauthenticated queries"],
                    )
                )

    # 3. Security headers check on base target
    hypotheses.append(
        SecurityHypothesis(
            id="hyp_headers_01",
            category="headers",
            target_url=target_url,
            target_type="page",
            description=f"Verify presence and strictness of defensive security headers (CSP, HSTS, X-Frame-Options) on {target_url}.",
            evidence_basis=["Baseline HTTP configuration check"],
            estimated_impact="low",
            estimated_likelihood="high",
            estimated_cost=1,
            suggested_test_ids=["web.security_headers"],
            prerequisites=[],
            expected_observations=["Missing Content-Security-Policy or Strict-Transport-Security headers"],
        )
    )

    # If there are distinct API subdomains, check security headers on the API domain too
    for host in list(seen_cors_hosts)[:2]:
        if urllib.parse.urlparse(host).netloc != urllib.parse.urlparse(target_url).netloc:
            hypotheses.append(
                SecurityHypothesis(
                    id=f"hyp_headers_api_{len(hypotheses)+1}",
                    category="headers",
                    target_url=host,
                    target_type="page",
                    description=f"Verify defensive security headers on API host {host}.",
                    evidence_basis=["Subdomain API baseline check"],
                    estimated_impact="low",
                    estimated_likelihood="high",
                    estimated_cost=1,
                    suggested_test_ids=["web.security_headers"],
                    prerequisites=[],
                    expected_observations=["Missing security headers on API host"],
                )
            )

    # 4. Sensitive infrastructure file exposure check (.env, .git, robots.txt, backups)
    hypotheses.append(
        SecurityHypothesis(
            id="hyp_infra_01",
            category="exposed_files",
            target_url=target_url,
            target_type="infrastructure",
            description=f"Inspect exposed configuration files, .git repository metadata, and environment artifacts on {target_url}.",
            evidence_basis=["Public target web server reconnaissance"],
            estimated_impact="high",
            estimated_likelihood="medium",
            estimated_cost=3,
            suggested_test_ids=["infra.exposed_files"],
            prerequisites=[],
            expected_observations=["Sensitive configuration or repository artifacts exposed via HTTP 200"],
        )
    )

    # 5. DevOps wrong practices & infrastructure misconfigurations (Server headers, TRACE, OpenAPI, stack traces)
    hypotheses.append(
        SecurityHypothesis(
            id="hyp_devops_01",
            category="devops",
            target_url=target_url,
            target_type="infrastructure",
            description=f"Audit {target_url} for DevOps wrong practices: server version banners, HTTP TRACE/XST, unauthenticated API schemas, and debug stack traces.",
            evidence_basis=["DevOps infrastructure security baseline"],
            estimated_impact="high",
            estimated_likelihood="high",
            estimated_cost=4,
            suggested_test_ids=["infra.devops_misconfig"],
            prerequisites=[],
            expected_observations=["Server version disclosure or HTTP TRACE enabled"],
        )
    )

    # 6. Insecure cookie attributes audit (Secure, HttpOnly, SameSite)
    hypotheses.append(
        SecurityHypothesis(
            id="hyp_cookies_01",
            category="cookies",
            target_url=target_url,
            target_type="page",
            description=f"Verify whether cookies emitted by {target_url} properly enforce Secure, HttpOnly, and SameSite protection flags.",
            evidence_basis=["Session management baseline audit"],
            estimated_impact="medium",
            estimated_likelihood="high",
            estimated_cost=1,
            suggested_test_ids=["web.insecure_cookies"],
            prerequisites=[],
            expected_observations=["Cookies missing Secure, HttpOnly, or SameSite attributes"],
        )
    )

    # 7. Object Storage & Open Bucket Listing Audit
    hypotheses.append(
        SecurityHypothesis(
            id="hyp_storage_01",
            category="storage",
            target_url=target_url,
            target_type="infrastructure",
            description=f"Audit {target_url} for open object storage buckets (S3, GCS, Azure, MinIO) and unauthenticated storage directory listing.",
            evidence_basis=["Object storage infrastructure baseline audit"],
            estimated_impact="critical",
            estimated_likelihood="medium",
            estimated_cost=4,
            suggested_test_ids=["infra.object_storage"],
            prerequisites=[],
            expected_observations=["Open S3/GCS bucket listing XML or exposed /storage, /uploads directory indexes"],
        )
    )

    # 8. JavaScript Bundle & Source Map Secret Harvester (AWS, GCP, Stripe, DB URIs, internal routes)
    hypotheses.append(
        SecurityHypothesis(
            id="hyp_bundle_secrets_01",
            category="secrets",
            target_url=target_url,
            target_type="infrastructure",
            description=f"Inspect client-side JavaScript bundles and source maps on {target_url} for hardcoded cloud credentials, API tokens, and internal database connection strings.",
            evidence_basis=["Client-side asset and bundle analysis"],
            estimated_impact="critical",
            estimated_likelihood="high",
            estimated_cost=3,
            suggested_test_ids=["infra.bundle_secrets"],
            prerequisites=[],
            expected_observations=["Cloud provider keys (AWS/GCP/Stripe), JWT tokens, or internal credentials embedded in JS bundles or source maps"],
        )
    )

    # 9. Remote Access & Management Interface Exposure (Docker, K8s, Spring Actuator, Jenkins, Consoles)
    admin_indicators = any(
        any(k in p.get("url", "").lower() for k in ("admin", "manage", "portal", "dashboard", "console", "control", "cockpit", "jenkins"))
        or p.get("is_admin_page", False)
        for p in discovered_pages
    ) or any(
        any(k in ep.get("url", "").lower() for k in ("admin", "actuator", "status", "metrics", "manage", "v1.40", "livez"))
        for ep in discovered_endpoints
    )

    hypotheses.append(
        SecurityHypothesis(
            id="hyp_remote_access_01",
            category="remote_access",
            target_url=target_url,
            target_type="infrastructure",
            description=f"Audit {target_url} for exposed remote management consoles, container daemon APIs (Docker/Kubernetes), and framework management endpoints (Spring Actuator).",
            evidence_basis=[
                "Autonomous Decision: Evaluated attack surface for administrative / remote access indicators",
                f"Management surface indicator: {'Identified administrative/management keywords in assets' if admin_indicators else 'Perimeter baseline exposure verification'}",
            ],
            estimated_impact="critical",
            estimated_likelihood="high" if admin_indicators else "medium",
            estimated_cost=4,
            suggested_test_ids=["infra.remote_access"],
            prerequisites=[],
            expected_observations=["Unauthenticated access to Docker API, Kubernetes Kubelet/livez, Spring Boot Actuator, or administrative consoles"],
        )
    )

    # 10. Database-Level Security & Exposed Management Consoles (Elasticsearch, CouchDB, InfluxDB, phpMyAdmin, Adminer, GraphQL Introspection)
    has_db_clues = any(
        any(k in ep.get("url", "").lower() for k in ("db", "mongo", "elastic", "redis", "sql", "query", "graphql", "data", "cat", "search"))
        for ep in discovered_endpoints
    ) or any(
        any(k in p.get("url", "").lower() for k in ("graphql", "db", "adminer", "phpmyadmin", "pma", "data"))
        for p in discovered_pages
    )

    hypotheses.append(
        SecurityHypothesis(
            id="hyp_db_security_01",
            category="db_security",
            target_url=target_url,
            target_type="infrastructure",
            description=f"Audit {target_url} for database-level security weaknesses: unauthenticated NoSQL/Search engines (Elasticsearch, CouchDB, InfluxDB), database management web tools (Adminer, phpMyAdmin, pgAdmin), and GraphQL full schema introspection.",
            evidence_basis=[
                "Autonomous Decision: Evaluated attack surface for database endpoints, query parameters, and storage layers",
                f"Database surface indicator: {'Identified database/query endpoints in attack surface' if has_db_clues else 'Perimeter database security baseline'}",
            ],
            estimated_impact="critical",
            estimated_likelihood="high" if has_db_clues else "medium",
            estimated_cost=4,
            suggested_test_ids=["infra.db_security"],
            prerequisites=[],
            expected_observations=["Unauthenticated Elasticsearch cluster root, CouchDB databases catalog, or GraphQL introspection disclosing database models"],
        )
    )

    # Check DevOps misconfigurations on API host if different subdomain
    for host in list(seen_cors_hosts)[:2]:
        if urllib.parse.urlparse(host).netloc != urllib.parse.urlparse(target_url).netloc:
            hypotheses.append(
                SecurityHypothesis(
                    id=f"hyp_devops_api_{len(hypotheses)+1}",
                    category="devops",
                    target_url=host,
                    target_type="infrastructure",
                    description=f"Audit API host {host} for DevOps wrong practices, exposed OpenAPI docs, and version banners.",
                    evidence_basis=["API gateway DevOps audit"],
                    estimated_impact="high",
                    estimated_likelihood="medium",
                    estimated_cost=4,
                    suggested_test_ids=["infra.devops_misconfig"],
                    prerequisites=[],
                    expected_observations=["Exposed API documentation or version disclosure on API host"],
                )
            )
            # Add database-level check on API host
            hypotheses.append(
                SecurityHypothesis(
                    id=f"hyp_db_api_{len(hypotheses)+1}",
                    category="db_security",
                    target_url=host,
                    target_type="infrastructure",
                    description=f"Audit API host {host} for unauthenticated database REST endpoints (Elasticsearch, CouchDB) and GraphQL schema leaks.",
                    evidence_basis=["API gateway database perimeter audit"],
                    estimated_impact="critical",
                    estimated_likelihood="high" if has_db_clues else "medium",
                    estimated_cost=4,
                    suggested_test_ids=["infra.db_security"],
                    prerequisites=[],
                    expected_observations=["Exposed database service or GraphQL introspection enabled on API host"],
                )
            )

    # Check exposed files on API host if different subdomain
    for host in list(seen_cors_hosts)[:2]:
        if urllib.parse.urlparse(host).netloc != urllib.parse.urlparse(target_url).netloc:
            hypotheses.append(
                SecurityHypothesis(
                    id=f"hyp_infra_api_{len(hypotheses)+1}",
                    category="exposed_files",
                    target_url=host,
                    target_type="infrastructure",
                    description=f"Inspect exposed configuration files and metadata on API host {host}.",
                    evidence_basis=["API host infrastructure reconnaissance"],
                    estimated_impact="high",
                    estimated_likelihood="medium",
                    estimated_cost=3,
                    suggested_test_ids=["infra.exposed_files"],
                    prerequisites=[],
                    expected_observations=["Sensitive configuration or repository artifacts exposed via HTTP 200"],
                )
            )

    decisions_taken = [
        f"Formulated {len(hypotheses)} prioritized security hypotheses across {len(seen_cors_hosts) + 1} targets.",
        "Autonomous Decision: Prioritized Remote Management exposure checks (Docker API, K8s, Spring Actuator, Jenkins)." if admin_indicators else "Autonomous Decision: Scheduled baseline Remote Management interface verification.",
        "Autonomous Decision: Prioritized Database Security audit (NoSQL REST engines, Adminer/phpMyAdmin consoles, GraphQL introspection)." if has_db_clues else "Autonomous Decision: Scheduled perimeter Database security baseline.",
    ]
    if state.get("auth_headers_secondary"):
        decisions_taken.append("Autonomous Decision: Multi-Tenant RBAC isolation matrix enabled with secondary tenant context.")
    decisions_taken.append("Autonomous Decision: Activated client-side JS bundle secrets harvester and source map analysis.")

    return HypothesisBatch(
        hypotheses=hypotheses,
        reasoning_summary=" | ".join(decisions_taken),
        stop_recommended=len(hypotheses) == 0,
    )


async def generate_security_hypotheses(state: AuditState) -> HypothesisBatch:
    """AI planner node using Google Vertex AI with deterministic fallback."""
    # Fast path for offline unit testing / local development benchmark
    if state.get("allow_local_testing"):
        return generate_heuristic_hypotheses(state)

    # Attempt Vertex AI structured generation if online
    try:
        from langchain_google_vertexai import ChatVertexAI
        from langchain_core.messages import SystemMessage, HumanMessage

        llm = ChatVertexAI(
            model_name=settings.GEMINI_PLANNER_MODEL,
            project=settings.GOOGLE_PROJECT_ID,
            location=settings.GOOGLE_LOCATION,
            temperature=0.1,
            max_retries=1,
        )

        structured_llm = llm.with_structured_output(HypothesisBatch)

        pages_summary = [
            {"url": p["url"], "title": p.get("title"), "forms_count": len(p.get("forms", []))}
            for p in state.get("discovered_pages", [])[:25]
        ]
        endpoints_summary = [
            {"url": ep["url"], "method": ep["method"], "requires_auth": ep.get("requires_auth")}
            for ep in state.get("discovered_endpoints", [])[:35]
        ]

        prompt = f"""
You are an expert offensive security researcher analyzing an authorized web attack surface.
Target: {state['target_url']}
Discovered Pages: {pages_summary}
Discovered API Endpoints: {endpoints_summary}
Available Test Categories: {state.get('test_categories', ['xss', 'sqli', 'idor', 'auth', 'cors', 'headers', 'cookies', 'devops', 'storage', 'pii', 'secrets', 'rbac', 'remote_access', 'db_security', 'exposed_files'])}

Formulate a prioritized batch of security hypotheses targeting the discovered web pages and API attack surface.
For each hypothesis:
- Explain the evidence basis from the observed attack surface.
- Assign appropriate impact and likelihood.
- Specify recommended test identifiers STRICTLY chosen from:
  1. 'api.idor_bola': For API endpoints with object identifiers (MongoDB ObjectIDs, numeric IDs, UUIDs, or id query parameters) to test for Broken Object Level Authorization.
  2. 'api.auth_bypass': For private/authenticated API routes (requires_auth=True, /api/v1/..., /catalogue, /seller, /profile, /orders) to verify that unauthenticated requests are rejected.
  3. 'api.cors': For API hosts and endpoints handling cross-origin requests to verify whether arbitrary origins (e.g. attacker domains) are reflected with credentials permitted.
  4. 'web.sqli.error': For query parameters, search endpoints, and form fields that query the backend database.
  5. 'web.xss.reflected': For form inputs and search query strings that may be reflected into the DOM.
  6. 'web.security_headers': For base target and API origins to verify Content-Security-Policy, HSTS, and X-Frame-Options.
  7. 'infra.exposed_files': For web and API hosts to inspect exposed configuration files (.env, .git, robots.txt, backups).
  8. 'infra.devops_misconfig': For web and API hosts to audit DevOps wrong practices (server/powered-by version disclosure, HTTP TRACE/XST, unauthenticated Swagger/OpenAPI docs, and debug stack trace leaks).
  9. 'web.insecure_cookies': For web applications and authentication endpoints to verify Secure, HttpOnly, and SameSite cookie attributes.
  10. 'infra.object_storage': For web and API hosts to detect open S3/GCS/Azure/MinIO buckets, XML ListBucketResult, and public storage directories.
  11. 'api.pii_leakage': For user, profile, seller, and order API endpoints to detect unmasked PII (SSNs, National IDs, credit cards, plain passwords, and personal contact details).
  12. 'infra.bundle_secrets': For web applications to parse client-side JavaScript bundles and source maps (.js.map) to detect hardcoded cloud credentials (AWS, GCP, Stripe), database URIs, and leaked internal API secrets.
  13. 'api.rbac_matrix': For authenticated API routes to verify multi-tenant isolation and detect horizontal privilege escalation by replaying requests with a secondary tenant token.
  14. 'infra.remote_access': For target and API origins to audit for exposed remote management consoles, container daemon APIs (Docker/Kubernetes), framework management (Spring Boot Actuator), and CI/CD portals (Jenkins, Portainer).
  15. 'infra.db_security': For target and API origins to audit for unauthenticated database REST engines (Elasticsearch, CouchDB, InfluxDB), database management web interfaces (Adminer, phpMyAdmin, pgAdmin), and GraphQL full schema introspection.
  16. 'api.nosql_injection': For JSON APIs handling document identifiers or query objects to test MongoDB operator injection ($ne, $gt, $regex).
  17. 'api.chatbot_security': For AI assistant / chatbot endpoints to audit for prompt extraction, guardrail override, unauthenticated execution, and SSRF.
"""

        result = await structured_llm.ainvoke([
            SystemMessage(content="You are an autonomous penetration testing planner. Formulate evidence-based hypotheses."),
            HumanMessage(content=prompt),
        ])

        if result and result.hypotheses:
            return result

    except Exception as e:
        logger.info(f"Using heuristic reasoning engine for hypotheses ({e})")

    # Fallback to deterministic reasoning engine
    return generate_heuristic_hypotheses(state)


def create_test_plans_from_hypotheses(hypotheses: List[SecurityHypothesis]) -> List[TestPlan]:
    """Convert prioritized hypotheses into concrete test execution plans."""
    plans: List[TestPlan] = []
    for hyp in hypotheses:
        for test_id in hyp.suggested_test_ids:
            plans.append(
                TestPlan(
                    hypothesis_id=hyp.id,
                    test_id=test_id,
                    target_url=hyp.target_url,
                    parameters={"category": hyp.category, "target_type": hyp.target_type},
                    request_budget=hyp.estimated_cost,
                    timeout_seconds=15,
                )
            )
    return plans
