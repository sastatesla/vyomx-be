import re
import urllib.parse
import httpx
from typing import List, Dict, Any, Set
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)


class BundleSecretsTest(SecurityTest):
    metadata = TestMetadata(
        test_id="infra.bundle_secrets",
        category="secrets",
        description="Scrape client-side JavaScript bundles and source maps (.js.map) for leaked credentials, cloud keys, database connection strings, and unlinked internal routes.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=8,
        timeout_seconds=20,
        expected_observations=[
            "Client-side JavaScript source maps (.js.map) publicly accessible in staging/production",
            "Hardcoded cloud credentials (AWS Access Keys, Google Cloud API Keys, Stripe secrets)",
            "Database connection strings (MongoDB, PostgreSQL) embedded in client script chunks",
            "Hidden or unlinked internal administrative API routes in JavaScript string literals",
        ],
    )

    SECRET_PATTERNS = [
        ("aws_key", r'\b(AKIA[0-9A-Z]{16})\b', "AWS Access Key ID"),
        ("gcp_key", r'\b(AIza[0-9A-Za-z\-_]{35})\b', "Google Cloud / Firebase API Key"),
        ("stripe_key", r'\b((?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,99})\b', "Stripe Secret / Restricted Key"),
        ("mongodb_uri", r'(mongodb(?:\+srv)?://[a-zA-Z0-9_\-\.:%]+@[^\s"\'<>]+)', "MongoDB Database Connection String"),
        ("postgres_uri", r'(postgres(?:ql)?://[a-zA-Z0-9_\-\.:%]+@[^\s"\'<>]+)', "PostgreSQL Database Connection String"),
        ("rsa_private_key", r'(-----BEGIN (?:RSA )?PRIVATE KEY-----)', "Private Cryptographic Key"),
        ("jwt_secret", r'\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)\b', "Hardcoded JWT Token"),
    ]

    def _mask_secret(self, secret: str) -> str:
        if len(secret) <= 8:
            return "********"
        return f"{secret[:4]}****{secret[-4:]}"

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url
            parsed = urllib.parse.urlparse(target)
            base_origin = f"{parsed.scheme}://{parsed.netloc}"

            # 1. Fetch target HTML page to extract script tags
            res = await client.get(target, timeout=context.http_timeout)
            requests_made = 1

            if res.status_code != 200:
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="inconclusive",
                    title="Target Page Inaccessible for Bundle Analysis",
                    description=f"Target {target} returned HTTP {res.status_code}.",
                    affected_url=target,
                    requests_made=1,
                )

            # Extract script tags
            html = res.text
            raw_script_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE)
            
            # Resolve relative URLs to absolute URLs
            script_urls: Set[str] = set()
            for src in raw_script_srcs:
                if src.startswith("//"):
                    script_urls.add(f"{parsed.scheme}:{src}")
                elif src.startswith("/"):
                    script_urls.add(f"{base_origin}{src}")
                elif src.startswith("http://") or src.startswith("https://"):
                    # Only include scripts from same domain / subdomains
                    if parsed.netloc in urllib.parse.urlparse(src).netloc:
                        script_urls.add(src)

            # Focus on application bundle chunks (Next.js _next/static or Vite assets)
            sorted_scripts = sorted(
                list(script_urls),
                key=lambda u: (
                    "_next" in u or "chunk" in u or "bundle" in u or "main" in u or "app" in u
                ),
                reverse=True,
            )[:6]

            found_secrets: List[Dict[str, Any]] = []
            source_maps_exposed: List[str] = []
            internal_routes: Set[str] = set()
            observations: List[str] = []

            for s_url in sorted_scripts:
                try:
                    s_res = await client.get(s_url, timeout=context.http_timeout)
                    requests_made += 1
                    if s_res.status_code != 200:
                        continue

                    s_text = s_res.text

                    # A. Check for corresponding source map
                    map_url = f"{s_url}.map"
                    try:
                        map_res = await client.get(map_url, timeout=context.http_timeout)
                        requests_made += 1
                        if map_res.status_code == 200 and ("sources" in map_res.text or "mappings" in map_res.text):
                            source_maps_exposed.append(map_url)
                            observations.append(f"Publicly accessible source map discovered at {map_url}")
                    except Exception:
                        pass

                    # B. Scan script body for hardcoded secrets
                    for key, pattern, label in self.SECRET_PATTERNS:
                        matches = re.findall(pattern, s_text)
                        for match in matches[:2]:
                            # Exclude known false positives (e.g. placeholder tokens)
                            if "example" in match.lower() or "your-" in match.lower():
                                continue
                            found_secrets.append({
                                "type": key,
                                "label": label,
                                "script_url": s_url,
                                "masked": self._mask_secret(str(match)),
                            })
                            observations.append(f"Hardcoded {label} detected in {s_url}: {self._mask_secret(str(match))}")

                    # C. Discover hidden / unlinked internal routes in JS string literals
                    discovered_routes = re.findall(
                        r'["\'](/(?:api/v[0-9]|admin|internal|payout|superadmin|debug)/[a-zA-Z0-9_\-/]+)["\']',
                        s_text,
                    )
                    for r_path in discovered_routes[:5]:
                        internal_routes.add(r_path)

                except Exception:
                    pass

            if found_secrets or source_maps_exposed:
                severity = "critical" if any(s["type"] in ("aws_key", "mongodb_uri", "postgres_uri", "stripe_key") for s in found_secrets) else "high"
                
                title_parts = []
                if found_secrets:
                    title_parts.append(f"{len(found_secrets)} Hardcoded Secrets")
                if source_maps_exposed:
                    title_parts.append(f"{len(source_maps_exposed)} Exposed Source Maps")
                
                title = f"Client-Side Bundle Exposure ({', '.join(title_parts)})"

                remediation_steps = [
                    "1. Immediately rotate any hardcoded cloud API keys, database credentials, or tokens discovered in client bundles.",
                    "2. Disable public source map generation in staging and production builds (e.g., set 'productionBrowserSourceMaps: false' in Next.js).",
                    "3. Ensure environment variables prefixed with NEXT_PUBLIC_ or VITE_ contain only public configurations, never private secret keys.",
                ]

                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity=severity,
                    confidence="confirmed",
                    title=title,
                    description=(
                        f"Analysis of client-side JavaScript bundles at {target} identified critical credential exposure "
                        "and/or publicly downloadable source map files (.js.map). Attackers can extract backend secrets and reconstruct the source repository."
                    ),
                    remediation="\n".join(remediation_steps),
                    affected_url=target,
                    evidence={
                        "secrets": found_secrets,
                        "source_maps": source_maps_exposed,
                        "discovered_internal_routes": list(internal_routes)[:10],
                    },
                    observations=observations,
                    requests_made=requests_made,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="negative",
                title="Client Bundles Clean (No Secrets or Source Maps Detected)",
                description=f"Scraped {len(sorted_scripts)} JavaScript chunks; no cloud keys, database URIs, or public source maps detected.",
                affected_url=target,
                requests_made=requests_made,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="inconclusive",
                title="Bundle Secrets Scraping Inconclusive",
                description=f"Error scraping JavaScript bundles: {str(e)}",
                affected_url=context.target_url,
                requests_made=1,
            )
