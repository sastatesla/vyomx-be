import re
import urllib.parse
from typing import List, Dict, Any, Set, Tuple
import httpx
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)


class MediaSecurityAndGuessingTest(SecurityTest):
    metadata = TestMetadata(
        test_id="api.media_security",
        category="media",
        description="Audit user-uploaded media, invoices, documents, attachments, and storage paths for unauthenticated external accessibility and predictable path/filename guessing.",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=12,
        timeout_seconds=18,
        expected_observations=[
            "Unauthenticated HTTP 200 response when requesting private media or documents outside application context",
            "Predictable sequential ID or timestamp-based media file path enumeration",
            "Direct access to sensitive tenant invoices, contracts, tax records, or employee ID documents via path guessing",
            "Cross-tenant media disclosure via entity identifier manipulation in download/media routes",
        ],
    )

    SENSITIVE_MEDIA_EXTENSIONS = (
        ".pdf", ".png", ".jpg", ".jpeg", ".webp", ".svg", ".docx", ".xlsx", ".csv", ".zip", ".tar.gz"
    )

    COMMON_DOCUMENT_FILENAMES = [
        "invoice.pdf",
        "contract.pdf",
        "statement.pdf",
        "tax.pdf",
        "salary.pdf",
        "id_proof.jpg",
        "passport.pdf",
        "agreement.pdf",
        "document.pdf",
        "1.pdf",
        "2.pdf",
        "avatar.png",
        "profile.jpg",
    ]

    COMMON_MEDIA_ROOTS = [
        "/uploads/",
        "/media/",
        "/storage/",
        "/files/",
        "/documents/",
        "/attachments/",
        "/invoices/",
        "/api/files/",
        "/api/media/",
        "/api/documents/",
        "/api/invoices/",
    ]

    def _is_media_content(self, res: httpx.Response) -> bool:
        """Check if HTTP response contains genuine media or binary document content."""
        if res.status_code != 200:
            return False

        ct = res.headers.get("content-type", "").lower()
        media_types = (
            "image/",
            "application/pdf",
            "application/octet-stream",
            "application/vnd.",
            "text/csv",
            "application/zip",
            "application/x-zip",
            "video/",
            "audio/",
        )
        if any(mt in ct for mt in media_types):
            # Verify body is not just an HTML error page returning 200
            body_start = res.content[:64]
            if b"<html" in body_start.lower() or b"<!doctype" in body_start.lower():
                return False
            return True

        # Check binary magic numbers
        body_start = res.content[:16]
        if (
            body_start.startswith(b"%PDF-") or
            body_start.startswith(b"\xFF\xD8\xFF") or
            body_start.startswith(b"\x89PNG") or
            body_start.startswith(b"GIF8") or
            body_start.startswith(b"PK\x03\x04")
        ):
            return True

        return False

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url
            parsed = urllib.parse.urlparse(target)
            base_origin = f"{parsed.scheme}://{parsed.netloc}"
            discovered_ids = context.parameters.get("discovered_ids", [])

            found_leaks: List[Dict[str, Any]] = []
            requests_made = 0

            # Isolated unauthenticated client (simulates an attacker outside the application)
            unauth_headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                "Referer": "https://google.com",
                "Origin": "https://untrusted-external-site.example.com",
            }

            transport = getattr(client, "_transport", None)

            async with httpx.AsyncClient(
                transport=transport,
                verify=False,
                follow_redirects=True,
                headers=unauth_headers,
                timeout=context.http_timeout,
            ) as unauth_client:

                # --- CHECK 1: Direct Unauthenticated Accessibility of Target Media ---
                is_direct_media_target = any(
                    target.lower().endswith(ext) or ext in parsed.path.lower()
                    for ext in self.SENSITIVE_MEDIA_EXTENSIONS
                ) or any(
                    r in parsed.path.lower()
                    for r in ("/media/", "/uploads/", "/storage/", "/files/", "/documents/", "/attachments/", "/invoices/")
                )

                if is_direct_media_target:
                    try:
                        res = await unauth_client.get(target)
                        requests_made += 1

                        if self._is_media_content(res):
                            ct = res.headers.get("content-type", "binary/media")
                            cl = res.headers.get("content-length", str(len(res.content)))
                            found_leaks.append({
                                "vector": "unauthenticated_media_access",
                                "url": target,
                                "status_code": res.status_code,
                                "content_type": ct,
                                "content_length": cl,
                                "description": f"Private media resource at {target} is publicly accessible outside the application without authentication.",
                            })
                    except Exception:
                        pass

                # --- CHECK 2: Media Sequential ID & Predictable Path Guessing ---
                # A: If URL has a numeric segment (e.g. /1042.pdf, /file_5.png, /media/12/)
                num_matches = re.findall(r'(\d+)', parsed.path)
                if num_matches:
                    original_num_str = num_matches[-1]
                    try:
                        orig_val = int(original_num_str)
                        test_candidates = [
                            str(orig_val - 1) if orig_val > 1 else "2",
                            str(orig_val + 1),
                            str(orig_val + 2),
                            "1",
                        ]
                        for c_num in test_candidates[:2]:
                            guessed_path = parsed.path.replace(original_num_str, c_num, 1)
                            guessed_url = f"{base_origin}{guessed_path}"
                            if guessed_url != target:
                                res = await unauth_client.get(guessed_url)
                                requests_made += 1

                                if self._is_media_content(res):
                                    found_leaks.append({
                                        "vector": "sequential_id_guessing",
                                        "url": guessed_url,
                                        "status_code": res.status_code,
                                        "content_type": res.headers.get("content-type", "binary"),
                                        "content_length": res.headers.get("content-length", str(len(res.content))),
                                        "description": f"Guessable sequential media file path discovered: mutated ID {original_num_str} -> {c_num} returned valid document outside application.",
                                    })
                                    break
                    except Exception:
                        pass

                # B: Common document guessing on media roots and tenant paths
                guess_roots = list(self.COMMON_MEDIA_ROOTS[:4])
                # Add tenant-specific media paths if entity IDs are discovered
                for eid in discovered_ids[:2]:
                    guess_roots.extend([
                        f"/uploads/{eid}/",
                        f"/uploads/companies/{eid}/",
                        f"/media/{eid}/",
                        f"/api/company/{eid}/documents/",
                        f"/api/company/{eid}/invoices/",
                        f"/api/company/{eid}/files/",
                    ])

                # Probe selected common sensitive document names against guess roots
                doc_probes = self.COMMON_DOCUMENT_FILENAMES[:4]
                for r_dir in guess_roots[:6]:
                    for doc_name in doc_probes[:2]:
                        if requests_made >= self.metadata.request_budget:
                            break
                        probe_url = f"{base_origin}{r_dir}{doc_name}"
                        try:
                            res = await unauth_client.get(probe_url)
                            requests_made += 1

                            if self._is_media_content(res):
                                found_leaks.append({
                                    "vector": "predictable_document_guessing",
                                    "url": probe_url,
                                    "status_code": res.status_code,
                                    "content_type": res.headers.get("content-type", "binary/document"),
                                    "content_length": res.headers.get("content-length", str(len(res.content))),
                                    "description": f"Predictable media/document discovered via filename guessing at {probe_url} (accessible without authentication).",
                                })
                                break
                        except Exception:
                            pass

                # --- CHECK 3: Cross-Tenant Media Parameter Tampering (Media IDOR) ---
                if len(discovered_ids) >= 2:
                    t1, t2 = discovered_ids[0], discovered_ids[1]
                    if t1 in target:
                        idor_url = target.replace(t1, t2)
                        try:
                            # Test using authenticated client to check horizontal tenant isolation
                            res = await client.get(idor_url, timeout=context.http_timeout)
                            requests_made += 1

                            if self._is_media_content(res):
                                found_leaks.append({
                                    "vector": "cross_tenant_media_idor",
                                    "url": idor_url,
                                    "status_code": res.status_code,
                                    "content_type": res.headers.get("content-type", "binary"),
                                    "content_length": res.headers.get("content-length", str(len(res.content))),
                                    "description": f"Cross-tenant media disclosure: swapping tenant ID {t1} with {t2} returned unauthorized media document.",
                                })
                        except Exception:
                            pass

            # --- OUTCOME EVALUATION ---
            if found_leaks:
                has_sensitive_docs = any(
                    any(ext in l["url"].lower() for ext in (".pdf", ".docx", ".xlsx", "invoice", "tax", "contract", "salary"))
                    for l in found_leaks
                )
                severity = "critical" if has_sensitive_docs else "high"
                title = "Unauthenticated Sensitive Media Exposure & Predictable Document Guessing" if has_sensitive_docs else "Unauthenticated Media Access Outside Application"

                observations = [
                    f"[{l['vector'].upper()}] Accessible file at {l['url']} returned HTTP {l['status_code']} ({l['content_type']}, {l['content_length']} bytes): {l['description']}"
                    for l in found_leaks
                ]

                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity=severity,
                    confidence="confirmed",
                    title=title,
                    description=(
                        f"The application allows unauthenticated access to user-uploaded media and documents outside the application context, "
                        f"and/or utilizes predictable path and filename schemes susceptible to enumeration. "
                        f"Discovered {len(found_leaks)} accessible media objects without authentication checks."
                    ),
                    remediation=(
                        "1. Implement strict session authentication and object-level authorization checks before serving uploaded media, documents, and invoices.\n"
                        "2. Eliminate predictable sequential identifiers (1.pdf, 2.pdf) or static company path schemes. Generate cryptographically secure random UUIDs (v4) or short-lived presigned URLs (e.g. AWS S3 / GCS presigned URLs with 15-minute TTL).\n"
                        "3. Enforce tenant isolation by verifying that the requesting user's tenant context owns the requested media asset.\n"
                        "4. Configure reverse proxies to deny unauthenticated external referrers from directly accessing storage, media, or upload directories."
                    ),
                    affected_url=found_leaks[0]["url"],
                    evidence={"media_leaks": found_leaks},
                    observations=observations,
                    requests_made=requests_made,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="not_vulnerable",
                title="Media Storage & Document Access Controls Secure",
                description="User-uploaded media and document endpoints rejected unauthenticated requests and resistant to filename guessing.",
                affected_url=target,
                requests_made=requests_made,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="inconclusive",
                title="Media Security Audit Inconclusive",
                description=f"Error evaluating media access: {str(e)}",
                affected_url=context.target_url,
                requests_made=1,
            )
