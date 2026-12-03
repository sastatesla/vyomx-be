import ipaddress
import time
from collections import defaultdict
from fastapi import Request


# Sliding-window in-memory login failure tracker: {ip_or_user: [timestamps]}
_failed_attempts: dict[str, list[float]] = defaultdict(list)


def get_client_ip(request: Request) -> str:
    """Extract real client IP handling reverse proxy headers."""
    # Check X-Forwarded-For header
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        client_ip = forwarded.split(",")[0].strip()
        return client_ip
    
    # Check X-Real-IP
    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        return real_ip.strip()

    # Fallback to direct client host
    if request.client and request.client.host:
        return request.client.host

    return "127.0.0.1"


def is_ip_allowed(client_ip: str, whitelist: list[str]) -> bool:
    """Validate client IP against configured IP addresses and CIDR networks."""
    # Loopback addresses are ALWAYS permitted to prevent absolute system lockout
    if client_ip in ("127.0.0.1", "::1", "localhost"):
        return True

    if not whitelist:
        return True

    try:
        target_addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return False

    for rule in whitelist:
        rule_str = str(rule).strip()
        if not rule_str:
            continue
        try:
            if "/" in rule_str:
                # CIDR Network check
                net = ipaddress.ip_network(rule_str, strict=False)
                if target_addr in net:
                    return True
            else:
                # Exact IP check
                exact_ip = ipaddress.ip_address(rule_str)
                if target_addr == exact_ip:
                    return True
        except ValueError:
            continue

    return False


def record_failed_attempt(identifier: str) -> int:
    """Record a failed login attempt for an IP or username; returns current failed count."""
    now = time.time()
    # Prune attempts older than 15 minutes (900 seconds)
    _failed_attempts[identifier] = [t for t in _failed_attempts[identifier] if now - t < 900]
    _failed_attempts[identifier].append(now)
    return len(_failed_attempts[identifier])


def is_rate_limited(identifier: str, max_attempts: int = 5, window_seconds: int = 900) -> tuple[bool, int]:
    """Check if identifier is rate-limited. Returns (is_blocked, remaining_lockout_seconds)."""
    now = time.time()
    attempts = [t for t in _failed_attempts[identifier] if now - t < window_seconds]
    _failed_attempts[identifier] = attempts
    
    if len(attempts) >= max_attempts:
        oldest_active = attempts[0]
        remaining = int(window_seconds - (now - oldest_active))
        return True, max(1, remaining)

    return False, 0


def clear_failed_attempts(identifier: str) -> None:
    """Reset failed attempts upon successful authentication."""
    if identifier in _failed_attempts:
        del _failed_attempts[identifier]
