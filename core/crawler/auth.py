"""Authentication parsing, JWT decoding, and Playwright context auth injection."""

import base64
import json
import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from playwright.async_api import BrowserContext

logger = logging.getLogger(__name__)


def parse_auth_storage(storage_input: Optional[str]) -> Tuple[Dict[str, str], Dict[str, str]]:
    """
    Extract session and local storage key-values from user input.
    Returns (session_storage_dict, local_storage_dict).
    """
    session_storage: Dict[str, str] = {}
    local_storage: Dict[str, str] = {}
    if not storage_input or not storage_input.strip():
        return session_storage, local_storage

    text = storage_input.strip()

    if text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    k_lower = k.lower().replace("_", "").replace("-", "")
                    if k_lower in ("session", "sessionstorage"):
                        _merge_storage_value(session_storage, v)
                    elif k_lower in ("local", "localstorage"):
                        _merge_storage_value(local_storage, v)
                    else:
                        session_storage[str(k)] = v if isinstance(v, str) else json.dumps(v)
                if session_storage or local_storage:
                    return session_storage, local_storage
        except Exception:
            pass

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        target_dict = None
        payload = ""
        line_upper = line.upper()

        if line_upper.startswith("SESSION") or line_upper.startswith("SESSION_STORAGE"):
            target_dict = session_storage
            payload = re.sub(r"^(?i:SESSION(?:_STORAGE)?)\s*[:=]?\s*", "", line).strip()
        elif line_upper.startswith("LOCAL") or line_upper.startswith("LOCAL_STORAGE"):
            target_dict = local_storage
            payload = re.sub(r"^(?i:LOCAL(?:_STORAGE)?)\s*[:=]?\s*", "", line).strip()

        if target_dict is not None and payload:
            if payload.startswith("{"):
                try:
                    obj = json.loads(payload)
                    if isinstance(obj, dict):
                        for k, v in obj.items():
                            target_dict[str(k)] = v if isinstance(v, str) else json.dumps(v)
                        continue
                except Exception:
                    pass
            if ":" in payload:
                pk, pv = payload.split(":", 1)
                target_dict[pk.strip()] = pv.strip().strip('"').strip("'")
            elif "=" in payload:
                pk, pv = payload.split("=", 1)
                target_dict[pk.strip()] = pv.strip().strip('"').strip("'")

    return session_storage, local_storage


def _merge_storage_value(target: Dict[str, str], value: Any) -> None:
    """Merge a dict or JSON-encoded dict into a storage map."""
    if isinstance(value, dict):
        for sk, sv in value.items():
            target[str(sk)] = sv if isinstance(sv, str) else json.dumps(sv)
    elif isinstance(value, str):
        try:
            decoded = json.loads(value)
            if isinstance(decoded, dict):
                for sk, sv in decoded.items():
                    target[str(sk)] = sv if isinstance(sv, str) else json.dumps(sv)
        except Exception:
            pass


def extract_jwt_token(
    headers: Dict[str, str],
    cookies: List[Dict[str, Any]],
    storage: Optional[Dict[str, str]] = None,
) -> Optional[str]:
    """Extract raw JWT string from headers, cookies, or session storage."""
    auth = headers.get("Authorization") or headers.get("authorization")
    if auth and "bearer " in auth.lower():
        parts = auth.split()
        if len(parts) >= 2:
            return parts[1]
    for c in cookies:
        val = str(c.get("value", ""))
        if val.startswith("eyJ"):
            return val
    if storage:
        for k in ("x-auth-tk", "token", "accessToken", "access_token", "jwt", "auth_token"):
            v = storage.get(k)
            if v and v.startswith("eyJ"):
                return v
    return None


def decode_jwt_payload_safe(token: str) -> Dict[str, Any]:
    """Decode JWT payload claims without requiring signature validation."""
    try:
        parts = token.split(".")
        if len(parts) >= 2:
            padded = parts[1] + "=" * (-len(parts[1]) % 4)
            return json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except Exception:
        pass
    return {}


def parse_auth_headers(headers_input: Optional[str]) -> Dict[str, str]:
    """Parse custom headers from JSON or multiline string format, ignoring storage tags."""
    if not headers_input or not headers_input.strip():
        return {}
    text = headers_input.strip()

    if text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                if any(
                    k.upper() in ("SESSION", "LOCAL", "SESSIONSTORAGE", "LOCALSTORAGE")
                    for k in parsed.keys()
                ) and not any(
                    k.lower() in ("authorization", "cookie", "x-auth-tk")
                    for k in parsed.keys()
                ):
                    return {}
                return {str(k): str(v) for k, v in parsed.items()}
        except Exception:
            pass

    headers: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"^(?i:SESSION(?:_STORAGE)?|LOCAL(?:_STORAGE)?)\s*[:=]\s*\{", line) or re.match(
            r"^(?i:SESSION|LOCAL)\s+\{", line
        ):
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            clean_k = k.strip()
            clean_v = v.strip()
            if clean_k and clean_v:
                headers[clean_k] = clean_v
        elif line.lower().startswith("bearer "):
            headers["Authorization"] = line
    return headers


def parse_auth_cookies(cookies_input: Optional[str], default_url: str) -> List[Dict[str, Any]]:
    """Parse session cookies from cookie string 'a=b; c=d' or JSON format, ignoring storage tags."""
    if not cookies_input or not cookies_input.strip():
        return []
    text = cookies_input.strip()

    if text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                cookies = []
                for item in parsed:
                    if isinstance(item, dict) and "name" in item and "value" in item:
                        cookie_dict = dict(item)
                        if "url" not in cookie_dict and "domain" not in cookie_dict:
                            cookie_dict["url"] = default_url
                        if "path" not in cookie_dict:
                            cookie_dict["path"] = "/"
                        cookies.append(cookie_dict)
                return cookies
        except Exception:
            pass
    elif text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                if any(
                    k.upper() in ("SESSION", "LOCAL", "SESSIONSTORAGE", "LOCALSTORAGE")
                    for k in parsed.keys()
                ):
                    return []
                return [
                    {"name": str(k).strip(), "value": str(v).strip(), "url": default_url, "path": "/"}
                    for k, v in parsed.items()
                ]
        except Exception:
            pass

    if text.lower().startswith("cookie:"):
        text = text[7:].strip()
    elif text.lower().startswith("cookie :"):
        text = text[8:].strip()

    raw_segments: List[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"^(?i:SESSION(?:_STORAGE)?|LOCAL(?:_STORAGE)?)\s*[:=]\s*\{", line) or re.match(
            r"^(?i:SESSION|LOCAL)\s+\{", line
        ):
            continue
        for part in line.split(";"):
            part = part.strip()
            if part:
                raw_segments.append(part)

    cookies: List[Dict[str, Any]] = []
    for pair in raw_segments:
        if "=" in pair:
            name, val = pair.split("=", 1)
            clean_name = name.strip()
            if clean_name.lower().startswith("cookie:"):
                clean_name = clean_name[7:].strip()
            clean_val = val.strip().strip('"').strip("'")
            if clean_name:
                cookies.append({
                    "name": clean_name,
                    "value": clean_val,
                    "url": default_url,
                    "path": "/",
                })
    return cookies


async def configure_context_auth(
    context: BrowserContext,
    start_url: str,
    parsed_headers: Dict[str, str],
    parsed_cookies: List[Dict[str, Any]],
    session_storage: Dict[str, str],
    local_storage: Dict[str, str],
    jwt_token: Optional[str],
) -> None:
    """Apply parsed headers, cookies, domain variants, and storage init scripts to a BrowserContext."""
    if jwt_token and not any(k.lower() == "authorization" for k in parsed_headers):
        parsed_headers["Authorization"] = f"Bearer {jwt_token}"

    if parsed_cookies and not any(k.lower() == "cookie" for k in parsed_headers):
        parsed_headers["Cookie"] = "; ".join(f"{c['name']}={c['value']}" for c in parsed_cookies)

    for c in parsed_cookies:
        c_name = c.get("name")
        if c_name and c_name.lower() not in [k.lower() for k in parsed_headers]:
            parsed_headers[c_name] = c["value"]

    if parsed_headers:
        await context.set_extra_http_headers(parsed_headers)

    if parsed_cookies:
        cookie_objects = [
            {
                "name": c["name"],
                "value": c["value"],
                "url": start_url,
                "path": "/",
                "sameSite": "Lax",
            }
            for c in parsed_cookies
        ]
        try:
            await context.add_cookies(cookie_objects)
        except Exception as e:
            logger.warning("Could not apply session cookies: %s", e)

        try:
            host = urlparse(start_url).hostname or ""
            parts = host.split(".")
            domain_variants = []
            if len(parts) >= 2:
                domain_variants.append("." + host)
                domain_variants.append("." + ".".join(parts[-2:]))
                if len(parts) >= 3:
                    domain_variants.append("." + ".".join(parts[-3:]))

            domain_cookies = [
                {
                    "name": c["name"],
                    "value": c["value"],
                    "domain": dom,
                    "path": "/",
                    "sameSite": "Lax",
                }
                for dom in set(domain_variants)
                for c in parsed_cookies
            ]
            if domain_cookies:
                await context.add_cookies(domain_cookies)
        except Exception:
            pass

    storage_statements: List[str] = []
    for c in parsed_cookies:
        c_name = c.get("name", "")
        c_val = c.get("value", "")
        if c_name and c_val:
            storage_statements.append(f"window.localStorage.setItem({json.dumps(c_name)}, {json.dumps(c_val)});")
            storage_statements.append(f"window.sessionStorage.setItem({json.dumps(c_name)}, {json.dumps(c_val)});")

    if jwt_token:
        for k in ["token", "accessToken", "access_token", "auth_token", "jwt", "x-auth-tk", "gz_auth_token", "auth"]:
            storage_statements.append(f"window.localStorage.setItem({json.dumps(k)}, {json.dumps(jwt_token)});")
            storage_statements.append(f"window.sessionStorage.setItem({json.dumps(k)}, {json.dumps(jwt_token)});")

    for sk, sv in session_storage.items():
        storage_statements.append(f"window.sessionStorage.setItem({json.dumps(sk)}, {json.dumps(sv)});")
        storage_statements.append(f"window.localStorage.setItem({json.dumps(sk)}, {json.dumps(sv)});")

    for lk, lv in local_storage.items():
        storage_statements.append(f"window.localStorage.setItem({json.dumps(lk)}, {json.dumps(lv)});")

    if storage_statements:
        script_body = "\n".join(storage_statements)
        init_js = f"""
            try {{
                {script_body}
                window.__PENTEST_SESSION_INITIALIZED__ = true;
            }} catch(e) {{}}
        """
        await context.add_init_script(init_js)
