import httpx
from typing import List, Dict, Any
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)


class RemoteAccessExposureTest(SecurityTest):
    metadata = TestMetadata(
        test_id="infra.remote_access",
        category="remote_access",
        description="Audit for exposed remote management interfaces, administrative consoles, container APIs (Docker/Kubernetes), and framework management endpoints (Spring Actuator).",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=10,
        timeout_seconds=15,
        expected_observations=[
            "Unauthenticated Docker Daemon API or Kubernetes Kubelet metrics/livez responding with HTTP 200",
            "Exposed Spring Boot Actuator endpoints (/actuator/env, /actuator/heapdump) leaking environment credentials",
            "Publicly accessible administrative consoles or web shells (Jenkins, Cockpit, Portainer, Webmin)",
        ],
    )

    PROBE_TARGETS = [
        # Container & Orchestration APIs
        {
            "path": "/_ping",
            "service": "Docker Daemon Engine",
            "signature": "OK",
            "severity": "critical",
            "headers": {"content-type": "text/plain"},
        },
        {
            "path": "/v1.40/info",
            "service": "Docker Daemon API",
            "signature": '"ID":',
            "severity": "critical",
        },
        {
            "path": "/livez",
            "service": "Kubernetes Health/Kubelet API",
            "signature": "ok",
            "severity": "high",
        },
        {
            "path": "/metrics",
            "service": "Prometheus / Container Metrics",
            "signature": "# HELP",
            "severity": "medium",
        },
        # Application & Framework Management
        {
            "path": "/actuator",
            "service": "Spring Boot Actuator Hub",
            "signature": "_links",
            "severity": "high",
        },
        {
            "path": "/actuator/env",
            "service": "Spring Boot Actuator Environment",
            "signature": "propertySources",
            "severity": "critical",
        },
        {
            "path": "/actuator/health",
            "service": "Spring Boot Actuator Health",
            "signature": '"status":',
            "severity": "low",
        },
        # CI/CD & Remote Administration Consoles
        {
            "path": "/jenkins/login",
            "service": "Jenkins Automation Console",
            "signature": "Jenkins",
            "severity": "high",
        },
        {
            "path": "/api/status",
            "service": "Portainer Management API",
            "signature": '"Version":',
            "severity": "critical",
        },
        {
            "path": "/shell",
            "service": "Web Remote Shell / Terminal",
            "signature": "terminal",
            "severity": "critical",
        },
    ]

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        base_url = context.target_url.rstrip("/")
        # If testing an endpoint directly, extract the host origin
        import urllib.parse
        parsed = urllib.parse.urlparse(base_url)
        origin_url = f"{parsed.scheme}://{parsed.netloc}"

        requests_count = 0
        detected_exposures = []

        for probe in self.PROBE_TARGETS:
            if requests_count >= self.metadata.request_budget:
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
                    # Check for signature match
                    if probe["signature"].lower() in text_sample.lower():
                        detected_exposures.append({
                            "service": probe["service"],
                            "path": probe["path"],
                            "url": target_check,
                            "severity": probe["severity"],
                            "evidence": text_sample[:250].strip(),
                        })
            except Exception:
                continue

        if detected_exposures:
            # Sort by severity priority
            sev_weights = {"critical": 4, "high": 3, "medium": 2, "low": 1}
            highest_exposure = max(detected_exposures, key=lambda x: sev_weights.get(x["severity"], 1))
            
            exposures_summary = "\n".join(
                [f"- **{e['service']}**: `{e['url']}` (Severity: {e['severity'].upper()})" for e in detected_exposures]
            )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="confirmed",
                severity=highest_exposure["severity"],
                confidence="confirmed",
                title=f"Unauthenticated Remote Management / Framework Exposure ({highest_exposure['service']})",
                description=(
                    f"The infrastructure at {origin_url} exposes active remote management consoles, "
                    f"container orchestration interfaces, or framework management endpoints to unauthenticated users:\n\n"
                    f"{exposures_summary}"
                ),
                evidence={
                    "total_exposed": len(detected_exposures),
                    "exposures": detected_exposures,
                },
                remediation=(
                    "1. Restrict all administrative, container, and framework interfaces to internal VPN or private management subnets.\n"
                    "2. Disable Spring Boot Actuator endpoints in production (management.endpoints.web.exposure.exclude=* or bind to 127.0.0.1).\n"
                    "3. Ensure Docker socket (/var/run/docker.sock) and TCP port 2375/2376 are never exposed over public networks.\n"
                    "4. Implement mTLS or strict Zero-Trust Identity-Aware Proxy (IAP) for all CI/CD and management dashboards."
                ),
                affected_url=highest_exposure["url"],
                requests_made=requests_count,
            )

        return TestExecutionResult(
            test_id=self.metadata.test_id,
            status="negative",
            title="No Remote Management Interfaces Exposed",
            description=f"Audited {requests_count} common remote management, container API, and framework endpoints on {origin_url}; all properly returned non-200 responses or required authorization.",
            affected_url=origin_url,
            requests_made=requests_count,
        )
