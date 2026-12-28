"""SSRF-safe, size-capped HTTP GET helper for external fetches."""
import ipaddress
import socket
from typing import Dict, Optional
from urllib.parse import urljoin, urlparse

import requests

DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # 5 MB
DEFAULT_MAX_REDIRECTS = 5


class UnsafeUrlError(ValueError):
    """Raised when a URL fails scheme or resolved-IP safety checks."""


def validate_public_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise UnsafeUrlError(f"Blocked non-HTTP(S) scheme: {parsed.scheme!r}")
    host = parsed.hostname
    if not host:
        raise UnsafeUrlError("Missing hostname")
    if host.lower() == "localhost":
        raise UnsafeUrlError("Blocked localhost")
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeUrlError(f"DNS lookup failed for {host}: {exc}") from exc
    if not infos:
        raise UnsafeUrlError(f"No DNS records for {host}")
    for info in infos:
        ip_str = info[4][0]
        ip = ipaddress.ip_address(ip_str)
        if not ip.is_global:
            raise UnsafeUrlError(f"Blocked non-global IP {ip_str} for {host}")
    return url


def safe_get(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 20,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
) -> requests.Response:
    """Perform an HTTP GET that checks every redirect hop and caps body size."""
    current = url
    for _ in range(max_redirects + 1):
        validate_public_url(current)
        resp = requests.get(current, headers=headers, timeout=timeout, allow_redirects=False, stream=True)
        if resp.is_redirect or resp.is_permanent_redirect:
            loc = resp.headers.get("Location")
            resp.close()
            if not loc:
                raise UnsafeUrlError("Redirect missing Location header")
            current = urljoin(current, loc)
            continue
        chunks = []
        total = 0
        try:
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise UnsafeUrlError(f"Response exceeded {max_bytes} byte cap")
                chunks.append(chunk)
            resp._content = b"".join(chunks)
            resp._content_consumed = True
        finally:
            resp.close()
        return resp
    raise UnsafeUrlError(f"Too many redirects (>{max_redirects})")
