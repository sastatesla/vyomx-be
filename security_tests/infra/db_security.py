import httpx
from typing import List, Dict, Any
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)


class DatabaseSecurityTest(SecurityTest):
    metadata = TestMetadata(
        test_id="infra.db_security",
        category="db_security",
        description="Audit for exposed database management consoles, unauthenticated NoSQL/Search DB REST APIs (Elasticsearch, CouchDB, InfluxDB), and GraphQL full schema introspection.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=12,
        timeout_seconds=15,
        expected_observations=[
            "Unauthenticated Elasticsearch cluster root or _cat/indices returning HTTP 200 with cluster metadata",
            "CouchDB /_all_dbs endpoint returning list of system and tenant databases",
            "Exposed database management web consoles (Adminer, phpMyAdmin, pgAdmin)",
            "GraphQL endpoint with introspection enabled disclosing complete database models and mutations",
        ],
    )

    PROBE_TARGETS = [
        # Search & NoSQL Databases
        {
            "path": "/",
            "service": "Elasticsearch Cluster Root",
            "signature": '"cluster_name"',
            "severity": "critical",
            "method": "GET",
        },
        {
            "path": "/_cat/indices",
            "service": "Elasticsearch Indices API",
            "signature": "green",
            "signature_alt": "yellow",
            "severity": "critical",
            "method": "GET",
        },
        {
            "path": "/_all_dbs",
            "service": "CouchDB Database Catalog",
            "signature": "_users",
            "severity": "critical",
            "method": "GET",
        },
        {
            "path": "/query?q=SHOW+DATABASES",
            "service": "InfluxDB REST API",
            "signature": '"results":',
            "severity": "high",
            "method": "GET",
        },
        # Database Web Management Interfaces
        {
            "path": "/adminer.php",
            "service": "Adminer Database Manager",
            "signature": "Adminer",
            "severity": "high",
            "method": "GET",
        },
        {
            "path": "/phpmyadmin/",
            "service": "phpMyAdmin Console",
            "signature": "phpMyAdmin",
            "severity": "high",
            "method": "GET",
        },
        {
            "path": "/pgadmin4/",
            "service": "pgAdmin 4 Console",
            "signature": "pgAdmin",
            "severity": "high",
            "method": "GET",
        },
    ]

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        base_url = context.target_url.rstrip("/")
        import urllib.parse
        parsed = urllib.parse.urlparse(base_url)
        origin_url = f"{parsed.scheme}://{parsed.netloc}"

        requests_count = 0
        detected_db_issues = []

        # 1. Probe database web interfaces and NoSQL REST endpoints
        for probe in self.PROBE_TARGETS:
            if requests_count >= self.metadata.request_budget - 2:
                break

            target_check = f"{origin_url}{probe['path']}"
            try:
                requests_count += 1
                res = await client.get(
                    target_check,
                    timeout=context.http_timeout,
                    follow_redirects=False,
                )

                if res.status_code == 200:
                    text_sample = res.text[:2000]
                    sig = probe.get("signature", "").lower()
                    sig_alt = probe.get("signature_alt", "").lower()
                    
                    matched = sig in text_sample.lower() or (sig_alt and sig_alt in text_sample.lower())
                    if matched:
                        detected_db_issues.append({
                            "service": probe["service"],
                            "path": probe["path"],
                            "url": target_check,
                            "severity": probe["severity"],
                            "type": "exposed_db_service",
                            "evidence": text_sample[:250].strip(),
                        })
            except Exception:
                continue

        # 2. Probe GraphQL Schema Introspection on potential GraphQL endpoints
        graphql_paths = ["/graphql", "/api/graphql", "/v1/graphql"]
        introspection_payload = {
            "query": "query IntrospectionQuery { __schema { queryType { name } types { name kind } } }"
        }

        for gpath in graphql_paths:
            if requests_count >= self.metadata.request_budget:
                break
            gurl = f"{origin_url}{gpath}"
            try:
                requests_count += 1
                res = await client.post(
                    gurl,
                    json=introspection_payload,
                    timeout=context.http_timeout,
                    follow_redirects=False,
                )
                if res.status_code == 200 and "__schema" in res.text and "types" in res.text:
                    detected_db_issues.append({
                        "service": "GraphQL Schema Introspection",
                        "path": gpath,
                        "url": gurl,
                        "severity": "medium",
                        "type": "graphql_introspection",
                        "evidence": "Introspection query successfully returned __schema types and database entity names.",
                    })
                    break
            except Exception:
                continue

        if detected_db_issues:
            sev_weights = {"critical": 4, "high": 3, "medium": 2, "low": 1}
            highest_issue = max(detected_db_issues, key=lambda x: sev_weights.get(x["severity"], 1))

            issues_summary = "\n".join(
                [f"- **{i['service']}**: `{i['url']}` (Severity: {i['severity'].upper()})" for i in detected_db_issues]
            )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="confirmed",
                severity=highest_issue["severity"],
                confidence="confirmed",
                title=f"Database-Level Security Weakness ({highest_issue['service']})",
                description=(
                    f"The target environment at {origin_url} exhibits database-level security exposures, "
                    f"unauthenticated database engines, or public administrative database consoles:\n\n"
                    f"{issues_summary}"
                ),
                evidence={
                    "total_issues": len(detected_db_issues),
                    "issues": detected_db_issues,
                },
                remediation=(
                    "1. Never expose database ports (9200, 5984, 8086, 6379, 27017) or REST APIs directly to the internet; place behind authenticated gateways.\n"
                    "2. Enable role-based database authentication (Elasticsearch Security/X-Pack, CouchDB admin passwords, InfluxDB auth-enabled=true).\n"
                    "3. Restrict or remove web-based database management tools (Adminer, phpMyAdmin) from public-facing web servers.\n"
                    "4. Disable GraphQL introspection queries in staging and production environments to prevent schema reconnaissance."
                ),
                affected_url=highest_issue["url"],
                requests_made=requests_count,
            )

        return TestExecutionResult(
            test_id=self.metadata.test_id,
            status="negative",
            title="Database-Level Security Enforced",
            description=f"Audited {requests_count} database REST APIs, administrative management consoles, and GraphQL endpoints on {origin_url}; no unauthenticated database services were exposed.",
            affected_url=origin_url,
            requests_made=requests_count,
        )
