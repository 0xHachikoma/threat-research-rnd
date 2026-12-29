"""SSRF-safe, DNS-pinned, size-capped HTTP helper for external fetches.

Eliminates DNS-rebinding TOCTOU by resolving DNS once, rejecting any non-global IP,
and subclassing urllib3 HTTPConnection / HTTPSConnection to override _new_conn() so
the TCP socket connects strictly to the validated IP while preserving the original
hostname for the HTTP Host header and TLS SNI verification.
"""
import ipaddress
import socket
from typing import Dict, Optional
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.poolmanager import PoolManager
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


def _make_pinned_conn_cls(base_cls, target_host: str, pinned_ip: str):
    class _PinnedConn(base_cls):
        def _new_conn(self):
            connect_host = pinned_ip if self.host.lower() == target_host else self.host
            extra_kw = {}
            if self.source_address:
                extra_kw["source_address"] = self.source_address
            if self.socket_options:
                extra_kw["socket_options"] = self.socket_options
            return urllib3_conn.create_connection(
                (connect_host, self.port),
                self.timeout,
                **extra_kw,
            )

    return _PinnedConn


class _PinnedIPAdapter(HTTPAdapter):
    """HTTPAdapter using real urllib3 ConnectionCls._new_conn() IP pinning."""

    def __init__(self, host: str, pinned_ip: str, **kwargs):
        self._target_host = host.lower()
        self._pinned_ip = pinned_ip
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        http_cls = _make_pinned_conn_cls(HTTPConnection, self._target_host, self._pinned_ip)
        https_cls = _make_pinned_conn_cls(HTTPSConnection, self._target_host, self._pinned_ip)

        class _PinnedHTTPPool(HTTPConnectionPool):
            ConnectionCls = http_cls

        class _PinnedHTTPSPool(HTTPSConnectionPool):
            ConnectionCls = https_cls

        pm = PoolManager(num_pools=connections, maxsize=maxsize, block=block, **pool_kwargs)
        pm.pool_classes_by_scheme = {
            "http": _PinnedHTTPPool,
            "https": _PinnedHTTPSPool,
        }
        self.poolmanager = pm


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
