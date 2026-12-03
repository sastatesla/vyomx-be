import re
import urllib.parse
import httpx
from typing import List, Dict, Any, Tuple
from backend.security_tests.base import (
    SecurityTest,
    TestMetadata,
    SafetyClassification,
    TestContext,
    TestExecutionResult,
)


class UserPIIExposureTest(SecurityTest):
    metadata = TestMetadata(
        test_id="api.pii_leakage",
        category="pii",
        description="Scan API responses for excessive data exposure, user PII (SSN, National IDs, credit cards, plain passwords, and personal contact details).",
        safety_classification=SafetyClassification.SAFE_ACTIVE,
        request_budget=2,
        timeout_seconds=15,
        expected_observations=[
            "Unmasked Social Security Numbers (SSN) or National ID numbers in API payload",
            "Credit card numbers or bank account identifiers exposed without truncation",
            "Plaintext passwords, password hashes, or private API secrets in JSON response",
            "Bulk personal customer emails and phone numbers in response body",
        ],
    )

    # Deterministic PII detection patterns
    PATTERNS: List[Tuple[str, str, str]] = [
        ("ssn", r'\b\d{3}-\d{2}-\d{4}\b', "Social Security Number (SSN)"),
        ("credit_card", r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|6(?:011|5[0-9]{2})[0-9]{12}|3[47][0-9]{13})\b', "Payment Card Number (PCI-DSS violation)"),
        ("password_field", r'"(?:password|passwd|password_hash|salt|secret_key|private_key)":\s*"([^"]+)"', "Plaintext Password or Cryptographic Secret"),
        ("pan_card", r'\b[A-Z]{5}[0-9]{4}[A-Z]\b', "Permanent Account Number (PAN)"),
        ("aadhaar", r'\b\d{4}\s\d{4}\s\d{4}\b', "Aadhaar / National Identity Number"),
        ("phone_email", r'"(?:email|phone|mobile)":\s*"([^"]+)"', "Unmasked Customer Contact Detail"),
    ]

    def _mask_evidence(self, pii_type: str, value: str) -> str:
        """Sanitize matched PII so real sensitive information is not persisted in plaintext logs."""
        if len(value) <= 4:
            return "***"
        if pii_type == "ssn":
            return f"***-**-{value[-4:]}"
        if pii_type == "credit_card":
            return f"{value[:4]}-****-****-{value[-4:]}"
        if pii_type == "password_field":
            return "[REDACTED_PASSWORD_HASH]"
        if "@" in value:
            name, domain = value.split("@", 1)
            return f"{name[:2]}***@{domain}"
        return f"{value[:2]}***{value[-2:]}"

    async def run(self, context: TestContext, client: httpx.AsyncClient) -> TestExecutionResult:
        try:
            target = context.target_url
            res = await client.get(target, timeout=context.http_timeout)
            
            # PII audits inspect JSON or text payloads
            content_type = res.headers.get("content-type", "").lower()
            if "image" in content_type or "octet-stream" in content_type:
                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="not_vulnerable",
                    title="Binary Content Skipped",
                    description="Endpoint returns binary/media content, not structured user records.",
                    affected_url=target,
                    requests_made=1,
                )

            body = res.text
            detected_pii: List[Dict[str, Any]] = []
            observations: List[str] = []

            for pii_key, pattern, label in self.PATTERNS:
                matches = re.findall(pattern, body, re.IGNORECASE)
                if matches:
                    unique_matches = list(set(matches))[:3]
                    masked_samples = [self._mask_evidence(pii_key, str(m)) for m in unique_matches]
                    detected_pii.append({
                        "type": pii_key,
                        "label": label,
                        "count": len(matches),
                        "samples": masked_samples,
                    })
                    observations.append(
                        f"Detected {len(matches)} instance(s) of {label}. Sample: {masked_samples[0]}"
                    )

            if detected_pii:
                is_critical = any(p["type"] in ("ssn", "credit_card", "password_field") for p in detected_pii)
                severity = "critical" if is_critical else "high"
                types_summary = ", ".join(p["label"].split(" (")[0] for p in detected_pii)

                return TestExecutionResult(
                    test_id=self.metadata.test_id,
                    status="confirmed",
                    severity=severity,
                    confidence="confirmed",
                    title=f"User PII & Excessive Sensitive Data Exposure ({types_summary})",
                    description=(
                        f"The API endpoint at {target} leaks sensitive user PII and confidential records "
                        f"in its response payload: {types_summary}. This violates data privacy standards (GDPR/HIPAA/PCI-DSS) "
                        "and exposes users to identity theft and account takeover."
                    ),
                    remediation=(
                        "1. Implement strict Data Transfer Object (DTO) projection to exclude sensitive backend database fields.\n"
                        "2. Mask or redact sensitive fields (SSN, credit card, phone, email) before serialization.\n"
                        "3. Never return password hashes, salts, or internal cryptographic tokens in client-facing APIs."
                    ),
                    affected_url=target,
                    evidence={"exposed_pii": detected_pii},
                    observations=observations,
                    requests_made=1,
                )

            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="negative",
                title="No Sensitive User PII Detected",
                description="API response does not leak unmasked SSNs, credit cards, plain passwords, or national IDs.",
                affected_url=target,
                requests_made=1,
            )

        except Exception as e:
            return TestExecutionResult(
                test_id=self.metadata.test_id,
                status="inconclusive",
                title="PII Audit Inconclusive",
                description=f"Error evaluating PII: {str(e)}",
                affected_url=context.target_url,
                requests_made=1,
            )
