import ipaddress
import socket
from urllib.parse import urlparse, urlunparse
from typing import Set, List, Optional, Tuple


class ScopeViolationError(ValueError):
    """Raised when an operation attempts to access an out-of-scope or restricted target."""
    pass


class ScopeValidator:
    """Deterministic scope validator enforcing domain boundaries and SSRF / rebinding protections."""

    # Disallowed IP networks (private, loopback, link-local, cloud metadata)
    DISALLOWED_NETWORKS = [
        ipaddress.ip_network("127.0.0.0/8"),      # Loopback IPv4
        ipaddress.ip_network("10.0.0.0/8"),       # Private RFC 1918
        ipaddress.ip_network("172.16.0.0/12"),    # Private RFC 1918
        ipaddress.ip_network("192.168.0.0/16"),   # Private RFC 1918
        ipaddress.ip_network("169.254.0.0/16"),   # Link-local / Cloud metadata (AWS, GCP, Azure)
        ipaddress.ip_network("0.0.0.0/8"),        # Current network
        ipaddress.ip_network("100.64.0.0/10"),    # Carrier-grade NAT
        ipaddress.ip_network("198.18.0.0/15"),    # Benchmarking
        ipaddress.ip_network("224.0.0.0/4"),      # Multicast
        ipaddress.ip_network("240.0.0.0/4"),      # Reserved
        ipaddress.ip_network("::1/128"),          # Loopback IPv6
        ipaddress.ip_network("fc00::/7"),         # Unique local IPv6
        ipaddress.ip_network("fe80::/10"),        # Link-local IPv6
    ]

    DISALLOWED_HOSTNAMES = {
        "localhost",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }

    def __init__(
        self,
        target_url: str,
        authorized_domains: Optional[List[str]] = None,
        allow_subdomains: bool = False,
        allow_local_testing: bool = False,  # Only for local development tests
    ):
        self.target_url = target_url
        self.allow_subdomains = allow_subdomains
        self.allow_local_testing = allow_local_testing

        parsed = urlparse(target_url)
        if not parsed.scheme or parsed.scheme not in ("http", "https"):
            raise ScopeViolationError(f"Target URL must use http or https scheme: {target_url}")
        
        self.base_host = (parsed.hostname or "").lower()
        if not self.base_host:
            raise ScopeViolationError(f"Could not extract hostname from target URL: {target_url}")

        self.authorized_domains: Set[str] = set()
        if authorized_domains:
            for d in authorized_domains:
                self.authorized_domains.add(d.strip().lower())
        self.authorized_domains.add(self.base_host)

    def is_private_ip(self, ip_str: str) -> bool:
        """Check if an IP string belongs to any private, loopback, or metadata network."""
        try:
            ip = ipaddress.ip_address(ip_str)
            for net in self.DISALLOWED_NETWORKS:
                if ip in net:
                    return True
            return False
        except ValueError:
            return True

    def resolve_and_validate_host(self, host: str) -> Tuple[bool, List[str], str]:
        """Resolve a host to IP addresses and ensure none are private or reserved.
        
        Returns:
            (is_valid, resolved_ips, reason)
        """
        host_lower = host.lower()

        if host_lower in self.DISALLOWED_HOSTNAMES and not self.allow_local_testing:
            return False, [], f"Blocked access to disallowed hostname: {host_lower}"

        # If it's already an IP address
        try:
            ip = ipaddress.ip_address(host_lower)
            if self.is_private_ip(str(ip)) and not self.allow_local_testing:
                return False, [str(ip)], f"Destination IP {ip} is private/reserved (SSRF protection)"
            return True, [str(ip)], "Valid IP address"
        except ValueError:
            pass

        # Resolve host via DNS
        try:
            addr_info = socket.getaddrinfo(host_lower, None)
            resolved_ips = list({item[4][0] for item in addr_info})
        except socket.gaierror as e:
            if self.allow_local_testing:
                # In test mode without network/DNS access, allow synthetic resolution
                return True, ["127.0.0.1"], "Allowed mock resolution in local testing"
            return False, [], f"DNS resolution failed for {host_lower}: {e}"

        if not resolved_ips:
            return False, [], f"No IP addresses resolved for {host_lower}"

        if not self.allow_local_testing:
            for ip_str in resolved_ips:
                if self.is_private_ip(ip_str):
                    return False, resolved_ips, f"Host {host_lower} resolved to private/metadata IP: {ip_str}"

        return True, resolved_ips, "Host validation passed"

    def is_in_scope(self, url: str) -> Tuple[bool, str]:
        """Validate whether a candidate URL is strictly in authorized scope.
        
        Returns:
            (is_in_scope, reason)
        """
        if not url:
            return False, "Empty URL"

        try:
            parsed = urlparse(url)
        except Exception as e:
            return False, f"Failed to parse URL: {e}"

        if parsed.scheme not in ("http", "https"):
            return False, f"Unsupported scheme: {parsed.scheme}"

        host = (parsed.hostname or "").lower()
        if not host:
            return False, "Missing hostname"

        # Check domain boundaries
        in_domain_scope = False
        for auth_domain in self.authorized_domains:
            if host == auth_domain:
                in_domain_scope = True
                break
            if self.allow_subdomains:
                if host.endswith("." + auth_domain):
                    in_domain_scope = True
                    break
                # Allow sibling subdomains under the same registered root domain (e.g. seller-stg.insiemly.com & api-stg.insiemly.com)
                parts = auth_domain.split(".")
                if len(parts) >= 2:
                    root_domain = ".".join(parts[-2:])
                    if host == root_domain or host.endswith("." + root_domain):
                        in_domain_scope = True
                        break

        if not in_domain_scope:
            return False, f"Host '{host}' is outside authorized scope {list(self.authorized_domains)}"

        # Validate IP resolution
        is_valid_ip, _, reason = self.resolve_and_validate_host(host)
        if not is_valid_ip:
            return False, reason

        return True, "URL is in scope"
