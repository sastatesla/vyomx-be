import hashlib
import json
import re
from typing import Any, Dict, Optional
from pydantic import BaseModel
from backend.config import settings


def redact_sensitive_value(value: str) -> str:
    """Mask sensitive string keeping only a prefix/suffix indicator."""
    if not value or len(value) <= 6:
        return "[REDACTED]"
    return f"{value[:3]}...[REDACTED]...{value[-3:]}"


def sanitize_headers(headers: Dict[str, str]) -> Dict[str, str]:
    """Sanitize headers dictionary by redacting sensitive values."""
    sanitized: Dict[str, str] = {}
    for key, value in headers.items():
        key_lower = key.lower()
        if any(sensitive in key_lower for sensitive in settings.REDACT_KEYS):
            sanitized[key] = redact_sensitive_value(str(value))
        else:
            sanitized[key] = str(value)
    return sanitized


def sanitize_payload(payload: str) -> str:
    """Sanitize request/response payload string by redacting password/token patterns."""
    if not payload:
        return ""
    # Redact common JSON keys
    for sensitive in settings.REDACT_KEYS:
        pattern = rf'("{sensitive}"\s*:\s*")([^"]+)(")'
        payload = re.sub(pattern, r'\1[REDACTED]\3', payload, flags=re.IGNORECASE)
    return payload


class CapturedExchange(BaseModel):
    """Structured capture of a single HTTP request-response exchange."""
    request_id: str
    url: str
    method: str
    resource_type: str  # document | xhr | fetch | script | stylesheet | image | other
    request_headers: Dict[str, str]
    request_body: Optional[str] = None
    response_status: Optional[int] = None
    response_headers: Optional[Dict[str, str]] = None
    response_excerpt: Optional[str] = None
    response_sha256: Optional[str] = None
    is_api_call: bool = False
    timestamp: float = 0.0

    @classmethod
    def create(
        cls,
        request_id: str,
        url: str,
        method: str,
        resource_type: str,
        request_headers: Dict[str, str],
        request_body: Optional[str] = None,
        response_status: Optional[int] = None,
        response_headers: Optional[Dict[str, str]] = None,
        response_body: Optional[str] = None,
        timestamp: float = 0.0,
    ) -> "CapturedExchange":
        # Sanitize headers
        sanitized_req_headers = sanitize_headers(request_headers)
        sanitized_res_headers = sanitize_headers(response_headers or {})

        # Sanitize and truncate body
        sanitized_req_body = sanitize_payload(request_body) if request_body else None
        
        excerpt = None
        sha256_hash = None
        if response_body:
            sha256_hash = hashlib.sha256(response_body.encode("utf-8", errors="replace")).hexdigest()
            # Truncate response excerpt to first 2000 chars to avoid memory bloat
            excerpt = sanitize_payload(response_body[:2000])

        is_api = resource_type in ("xhr", "fetch") or (
            response_headers and "json" in response_headers.get("content-type", "").lower()
        )

        return cls(
            request_id=request_id,
            url=url,
            method=method,
            resource_type=resource_type,
            request_headers=sanitized_req_headers,
            request_body=sanitized_req_body,
            response_status=response_status,
            response_headers=sanitized_res_headers,
            response_excerpt=excerpt,
            response_sha256=sha256_hash,
            is_api_call=is_api,
            timestamp=timestamp,
        )
