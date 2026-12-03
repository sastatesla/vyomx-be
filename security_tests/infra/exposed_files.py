import urllib.parse
import httpx
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)


class ExposedFilesTest(SecurityTest):
    metadata = TestMetadata(
        test_id="infra.exposed_files",
        category="exposed_files",
        description="Check for commonly exposed sensitive files (.git, .env, robots.txt, backups).",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=4,
        timeout_seconds=15,
        expected_observations=["Sensitive configuration or repository files accessible via HTTP 200"],
    )

    SENSITIVE_PATHS = [
        ("/.env", ["DB_", "API_", "SECRET", "KEY", "PASSWORD", "APP_"]),
        ("/.env.local", ["DB_", "API_", "SECRET", "KEY", "PASSWORD"]),
        ("/.git/HEAD", ["ref: refs/"]),
        ("/.git/config", ["[core]", "repositoryformatversion"]),
        ("/docker-compose.yml", ["version:", "services:", "image:"]),
        ("/Dockerfile", ["FROM ", "WORKDIR ", "RUN "]),
        ("/actuator/env", ["propertySources", "activeProfiles"]),
        ("/robots.txt", ["User-agent", "Disallow"]),
    ]

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            parsed = urllib.parse.urlparse(context.target_url)
            base_origin = f"{parsed.scheme}://{parsed.netloc}"

            found_files = []
            requests_made = 0

            for path, signatures in self.SENSITIVE_PATHS:
                check_url = f"{base_origin}{path}"
                requests_made += 1
                try:
                    res = await client.get(check_url, timeout=context.http_timeout)
                    if res.status_code == 200:
                        text = res.text
                        if any(sig.lower() in text.lower() for sig in signatures):
                            found_files.append({
                                "path": path,
                                "url": check_url,
                                "excerpt": text[:150],
                                "is_critical": ".env" in path or ".git" in path,
                            })
                except Exception:
                    pass

            if found_files:
                critical = any(f["is_critical"] for f in found_files)
                severity = "critical" if critical else "info"
                paths_str = ", ".join(f["path"] for f in found_files)

                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity=severity,
                    confidence="confirmed",
                    title=f"Exposed Sensitive Infrastructure Files ({paths_str})",
                    description=(
                        f"The web server exposes sensitive configuration or administrative metadata files: {paths_str}. "
                        "These files may leak database credentials, secret keys, or internal application structure."
                    ),
                    remediation="Configure the web server or reverse proxy to deny access to dot-files (.env, .git) and restrict backup files.",
                    affected_url=found_files[0]["url"],
                    evidence={"exposed_files": found_files},
                    observations=[f"Publicly accessible file found at {f['url']}: {f['excerpt']}" for f in found_files],
                    requests_made=requests_made,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="not_vulnerable",
                title="No Exposed Sensitive Files Detected",
                description="Standard sensitive files (.git, .env) are blocked or return 404.",
                affected_url=base_origin,
                requests_made=requests_made,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="error",
                title="Exposed Files Test Error",
                description=str(e),
                affected_url=context.target_url,
                requests_made=1,
            )
