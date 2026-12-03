from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
import posixpath


def normalize_url(raw_url: str, strip_query: bool = False) -> str:
    """Normalize and canonicalize a URL for deduplication.
    
    1. Lowercase scheme and host
    2. Remove default ports (:80 for http, :443 for https)
    3. Collapse redundant path segments (e.g., /foo/../bar -> /bar)
    4. Strip fragments (#...)
    5. Sort query parameters deterministically
    6. Normalize trailing slashes
    """
    if not raw_url:
        return ""

    parsed = urlparse(raw_url.strip())

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()

    # Remove standard ports
    if scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    elif scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]

    # Normalize path
    path = parsed.path
    if not path:
        path = "/"
    else:
        # Resolve ./ and ../
        path = posixpath.normpath(path)
        # Preserve root slash
        if not path.startswith("/"):
            path = "/" + path
        # Normalize trailing slash: keep trailing slash only if root
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")

    # Sort query parameters
    query_str = ""
    if parsed.query and not strip_query:
        params = parse_qsl(parsed.query, keep_blank_values=True)
        sorted_params = sorted(params, key=lambda x: (x[0], x[1]))
        query_str = urlencode(sorted_params)

    # Omit fragments (#) completely
    return urlunparse((scheme, netloc, path, "", query_str, ""))


class Deduplicator:
    """Tracks observed URLs, forms, and endpoints to prevent duplicate processing."""

    def __init__(self):
        self._seen_urls: set[str] = set()
        self._seen_endpoints: set[tuple[str, str]] = set()  # (method, normalized_url)
        self._seen_forms: set[tuple[str, str, tuple[str, ...]]] = set()  # (action, method, sorted_input_names)

    def is_new_url(self, raw_url: str) -> bool:
        """Check and mark a URL as visited."""
        canonical = normalize_url(raw_url)
        if not canonical or canonical in self._seen_urls:
            return False
        self._seen_urls.add(canonical)
        return True

    def is_new_endpoint(self, method: str, raw_url: str) -> bool:
        """Check and mark an API/HTTP endpoint as seen."""
        canonical = normalize_url(raw_url)
        key = (method.upper(), canonical)
        if key in self._seen_endpoints:
            return False
        self._seen_endpoints.add(key)
        return True

    def is_new_form(self, action: str, method: str, input_names: list[str]) -> bool:
        """Check and mark a form as seen."""
        canonical_action = normalize_url(action)
        key = (canonical_action, method.upper(), tuple(sorted(input_names)))
        if key in self._seen_forms:
            return False
        self._seen_forms.add(key)
        return True

    @property
    def seen_count(self) -> int:
        return len(self._seen_urls)
