"""SSRF-safe, DNS-pinned, size-capped HTTP helper for external fetches.

Eliminates DNS-rebinding TOCTOU by resolving DNS once, rejecting any non-global IP,
and pinning the urllib3 TCP connection directly to the validated IP address while
preserving the original hostname for the HTTP Host header and TLS SNI verification.
"""
import ipaddress
import socket
from typing import Dict, Optional
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util import connection as urllib3_conn

DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # 5 MB
DEFAULT_MAX_REDIRECTS = 5


class UnsafeUrlError(ValueError):
    """Raised when a URL fails scheme, DNS, or resolved-IP safety checks."""


def resolve_public_ip(url: str) -> str:
    """Validate URL scheme/host and return a single verified global IP string."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise UnsafeUrlError(f"Blocked non-HTTP(S) scheme: {parsed.scheme!r}")
    host = parsed.hostname
    if not host:
        raise UnsafeUrlError("Missing hostname")
    if host.lower() == "localhost":
        raise UnsafeUrlError("Blocked localhost")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeUrlError(f"DNS lookup failed for {host}: {exc}") from exc
    if not infos:
        raise UnsafeUrlError(f"No DNS records for {host}")
    resolved = []
    for info in infos:
        ip_str = info[4][0]
        ip = ipaddress.ip_address(ip_str)
        if not ip.is_global:
            raise UnsafeUrlError(f"Blocked non-global IP {ip_str} for {host}")
        resolved.append(ip_str)
    return resolved[0]


def validate_public_url(url: str) -> str:
    """Validate URL and return it if every resolved IP is globally routable."""
    resolve_public_ip(url)
    return url


class _PinnedIPAdapter(HTTPAdapter):
    """HTTPAdapter that connects directly to a pre-validated IP (no second DNS lookup)."""

    def __init__(self, host: str, pinned_ip: str, **kwargs):
        self._target_host = host.lower()
        self._pinned_ip = pinned_ip
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self._wrap_create_connection()

    def _wrap_create_connection(self):
        orig_create = urllib3_conn.create_connection
        target_host = self._target_host
        pinned_ip = self._pinned_ip

        def _pinned_create(address, *args, **kwargs):
            req_host, req_port = address
            if str(req_host).lower() == target_host:
                return orig_create((pinned_ip, req_port), *args, **kwargs)
            return orig_create(address, *args, **kwargs)

        self.poolmanager.connection_pool_kw["_create_connection"] = _pinned_create


def _safe_request(
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 20,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
) -> requests.Response:
    current = url
    for _ in range(max_redirects + 1):
        pinned_ip = resolve_public_ip(current)
        parsed = urlparse(current)
        session = requests.Session()
        adapter = _PinnedIPAdapter(parsed.hostname or "", pinned_ip)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        try:
            resp = session.request(
                method,
                current,
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
            )
            if resp.is_redirect or resp.is_permanent_redirect:
                loc = resp.headers.get("Location")
                resp.close()
                if not loc:
                    raise UnsafeUrlError("Redirect missing Location header")
                current = urljoin(current, loc)
                continue
            if method.upper() == "HEAD":
                resp.close()
                return resp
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
        finally:
            session.close()
    raise UnsafeUrlError(f"Too many redirects (>{max_redirects})")


def safe_get(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 20,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
) -> requests.Response:
    """Perform a DNS-pinned, redirect-checked, size-capped HTTP GET."""
    return _safe_request("GET", url, headers=headers, timeout=timeout, max_bytes=max_bytes, max_redirects=max_redirects)


def safe_head(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 10,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
) -> requests.Response:
    """Perform a DNS-pinned, redirect-checked HTTP HEAD."""
    return _safe_request("HEAD", url, headers=headers, timeout=timeout, max_bytes=0, max_redirects=max_redirects)
