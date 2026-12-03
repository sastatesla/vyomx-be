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


class ObjectStorageMisconfigTest(SecurityTest):
    metadata = TestMetadata(
        test_id="infra.object_storage",
        category="storage",
        description="Audit for open object storage buckets (S3, GCS, Azure, MinIO), public directory listing, and unprotected cloud storage paths.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=6,
        timeout_seconds=15,
        expected_observations=[
            "XML ListBucketResult or Contents tag indicating open bucket listing",
            "Unauthenticated directory listing on /storage, /uploads, /backups, or /media",
            "Publicly accessible bucket metadata disclosing internal infrastructure",
        ],
    )

    STORAGE_PATHS = [
        ("/?max-keys=2", ["<ListBucketResult", "<Contents>", "<BucketLoggingStatus", "<ListAllMyBucketsResult", "<EnumerationResults"]),
        ("/storage/", ["<ListBucketResult", "Index of /storage", "parent directory", "<Contents>"]),
        ("/uploads/", ["<ListBucketResult", "Index of /uploads", "<Contents>", "parent directory"]),
        ("/media/", ["<ListBucketResult", "Index of /media", "<Contents>"]),
        ("/backups/", ["<ListBucketResult", "Index of /backups", "<Contents>", ".sql", ".tar.gz", ".zip"]),
        ("/s3/", ["<ListBucketResult", "<Contents>", "minio"]),
    ]

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url
            parsed = urllib.parse.urlparse(target)
            base_origin = f"{parsed.scheme}://{parsed.netloc}"

            found_issues: List[Dict[str, Any]] = []
            requests_made = 0

            # 1. Probe common object storage and bucket listing paths
            for path, signatures in self.STORAGE_PATHS:
                probe_url = f"{base_origin}{path}"
                try:
                    res = await client.get(probe_url, timeout=context.http_timeout)
                    requests_made += 1

                    if res.status_code == 200:
                        body = res.text
                        for sig in signatures:
                            if sig.lower() in body.lower():
                                is_bucket = "<ListBucketResult" in body or "<Contents>" in body or "<EnumerationResults" in body
                                found_issues.append({
                                    "url": probe_url,
                                    "path": path,
                                    "signature": sig,
                                    "is_open_bucket": is_bucket,
                                    "excerpt": body[:200].strip(),
                                })
                                break
                except Exception:
                    pass

            # 2. Check for S3/GCS cloud storage headers on target URL
            try:
                base_res = await client.get(target, timeout=context.http_timeout)
                requests_made += 1
                headers = {k.lower(): v for k, v in base_res.headers.items()}

                if "x-amz-bucket-region" in headers or "x-amz-request-id" in headers:
                    # Amazon S3 / MinIO indicator
                    s3_bucket = headers.get("x-amz-bucket-region", "")
                    # Test root bucket listing
                    s3_probe = await client.get(f"{base_origin}/?max-keys=1", timeout=context.http_timeout)
                    requests_made += 1
                    if "<ListBucketResult" in s3_probe.text:
                        found_issues.append({
                            "url": f"{base_origin}/?max-keys=1",
                            "path": "/?max-keys=1",
                            "signature": "<ListBucketResult>",
                            "is_open_bucket": True,
                            "excerpt": s3_probe.text[:200],
                        })
            except Exception:
                pass

            if found_issues:
                has_open_bucket = any(i["is_open_bucket"] for i in found_issues)
                severity = "critical" if has_open_bucket else "high"
                title = "Publicly Readable Object Storage / Open Bucket Listing" if has_open_bucket else "Exposed Storage Directory Listing"

                observations = [
                    f"Path '{i['path']}' returned HTTP 200 with signature '{i['signature']}': {i['excerpt']}..."
                    for i in found_issues
                ]

                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity=severity,
                    confidence="confirmed",
                    title=title,
                    description=(
                        f"The environment at {base_origin} allows public, unauthenticated access to object storage "
                        "or directory listing. Attackers can enumerate all stored files, documents, and backups."
                    ),
                    remediation=(
                        "1. Enable 'Block Public Access' (BPA) on the S3/GCS/MinIO bucket policy.\n"
                        "2. Remove s3:ListBucket permissions from anonymous (Principal: *) IAM policies.\n"
                        "3. Restrict /storage, /uploads, and /backups paths via reverse proxy access control."
                    ),
                    affected_url=found_issues[0]["url"],
                    evidence={"storage_issues": found_issues},
                    observations=observations,
                    requests_made=requests_made,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="negative",
                title="Object Storage Access Controls Secure",
                description="No public S3/GCS bucket listings or open storage directory indexes were detected.",
                affected_url=base_origin,
                requests_made=requests_made,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="inconclusive",
                title="Object Storage Audit Inconclusive",
                description=f"Error evaluating object storage: {str(e)}",
                affected_url=context.target_url,
                requests_made=1,
            )
