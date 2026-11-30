"""
Fail-closed outbound HTTPS validation, DNS/IP pinning, zero-redirect handling, and bounded stream reads.

Leaf module of the `mellyn.oauth_client` family (`oauth_client -> oauth_flows -> safe_http`).
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request
from typing import Any, ClassVar

from mellyn.egress import EgressValidator, is_public_routable_ip
from mellyn.egress_proxy import validate_egress_domain

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1"})


class OAuthError(RuntimeError):
    """Raised fail-closed when OAuth 2.1 discovery, validation, or token acquisition fails."""


def canonical_resource_uri(raw_url: str) -> str:
    """Return an RFC 8707 canonical resource URI (normalized scheme/host, no fragment)."""
    parsed = urllib.parse.urlparse(raw_url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port
    if ":" in host:
        host_fmt = f"[{host}]"
    else:
        host_fmt = host
    netloc = f"{host_fmt}:{port}" if port is not None else host_fmt
    return urllib.parse.urlunparse((scheme, netloc, parsed.path, parsed.params, parsed.query, ""))


def validate_outbound_url(
    raw_url: str,
    *,
    allowed_domains: frozenset[str] | None = None,
    allow_loopback_http: bool = False,
) -> str:
    """
    Validate an outbound MCP/OAuth endpoint URL fail-closed.

    Requires `https://`, rejects userinfo credentials, fragments, control characters, IP literals,
    `.localhost`/`.local`, invalid ports, and hosts missing from `allowed_domains` when supplied.
    Loopback `http://127.0.0.1` / `http://[::1]` is permitted only when `allow_loopback_http=True`.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("Outbound URL must be a non-empty string.")
    if _CONTROL_CHARS_RE.search(raw_url):
        raise ValueError("Outbound URL contains control characters.")

    trimmed = raw_url.strip()
    try:
        parsed = urllib.parse.urlparse(trimmed)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Malformed outbound URL authority or port.") from exc

    if parsed.fragment:
        raise ValueError("Outbound URL must not contain a fragment identifier.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Outbound URLs with embedded credentials/userinfo are forbidden.")

    hostport = parsed.netloc
    if "]" in hostport:
        _, _, after_bracket = hostport.rpartition("]")
        has_colon_port = ":" in after_bracket
    else:
        has_colon_port = ":" in hostport
    if has_colon_port and (port is None or port <= 0):
        raise ValueError("Outbound URL specifies an empty or invalid port.")

    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ValueError("Outbound URL is missing a valid hostname.")

    if allow_loopback_http and hostname in _LOOPBACK_HOSTS and scheme in ("http", "https"):
        return canonical_resource_uri(trimmed)

    if scheme != "https":
        raise ValueError(f"Disallowed URL scheme '{parsed.scheme}'; only https is permitted.")
    if hostname == "localhost" or hostname.endswith(".localhost") or hostname.endswith(".local"):
        raise ValueError("Loopback or .local hostname is forbidden.")
    if EgressValidator._is_ip_literal(hostname):
        raise ValueError("Direct IP literals are forbidden in remote URLs; use an allowlisted domain.")

    norm_host = validate_egress_domain(hostname)
    if allowed_domains is not None and not EgressValidator(allowed_domains).is_domain_allowlisted(norm_host):
        raise ValueError(f"Destination host '{norm_host}' is not in the egress domain allowlist.")

    return canonical_resource_uri(trimmed)


def extract_url_host(raw_url: str) -> str:
    """Return lowercase normalized hostname from a validated URL."""
    return (urllib.parse.urlparse(raw_url.strip()).hostname or "").strip().lower().rstrip(".")


def _apply_stream_deadline(stream: Any, deadline: float | None) -> None:
    """Enforce an absolute monotonic `deadline` across chunked reads by tightening any underlying socket timeout."""
    if deadline is None:
        return
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("HTTP response read exceeded total deadline.")
    for candidate in (
        stream,
        getattr(stream, "fp", None),
        getattr(getattr(stream, "fp", None), "raw", None),
        getattr(stream, "raw", None),
    ):
        sock = getattr(candidate, "_sock", None)
        settimeout = getattr(sock, "settimeout", None)
        if callable(settimeout):
            settimeout(remaining)
            return


def read_bounded_bytes(stream: Any, *, max_bytes: int, deadline: float | None = None) -> bytes:
    """Read an HTTP response stream in bounded chunks within optional `deadline` and `max_bytes`."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive.")
    buf = bytearray()
    chunk_size = min(4_096, max_bytes + 1)
    read_fn = getattr(stream, "read1", None)
    if not callable(read_fn):
        read_fn = stream.read
    while True:
        _apply_stream_deadline(stream, deadline)
        chunk = read_fn(chunk_size)
        if not chunk:
            break
        if len(buf) + len(chunk) > max_bytes:
            raise ValueError(f"HTTP response exceeded maximum size of {max_bytes} bytes.")
        buf.extend(chunk)
    return bytes(buf)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP 3xx redirects fail-closed so requests never follow cross-host redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        del req, fp, msg, headers, newurl
        raise OAuthError(f"Outbound HTTP redirect ({code}) rejected (fail-closed).")


def _normalize_connect_host(host: str) -> str:
    bare = host.strip().lower().rstrip(".")
    if bare.startswith("[") and bare.endswith("]"):
        bare = bare[1:-1]
    return bare


def _resolve_pinned_addresses(
    host: str,
    port: int,
    *,
    allow_loopback: bool,
) -> list[tuple[int, int, int, tuple[Any, ...]]]:
    """Resolve `host:port` once and fail closed unless every address is permitted for connect."""
    bare_host = _normalize_connect_host(host)
    if not bare_host:
        raise OAuthError("Outbound host is empty at connect time.")

    is_literal_loopback = allow_loopback and bare_host in _LOOPBACK_HOSTS
    if not is_literal_loopback:
        if bare_host == "localhost" or bare_host.endswith(".localhost") or bare_host.endswith(".local"):
            raise OAuthError("Loopback or .local hostname rejected at connect time.")
        if EgressValidator._is_ip_literal(bare_host):
            raise OAuthError("Direct IP literals rejected at connect time.")

    try:
        raw_addrs = socket.getaddrinfo(bare_host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise OAuthError(f"DNS resolution failed for '{bare_host}': {exc}") from exc

    if not raw_addrs:
        raise OAuthError(f"DNS resolution returned no stream addresses for '{bare_host}'.")

    validated: list[tuple[int, int, int, tuple[Any, ...]]] = []
    for family, socktype, proto, _canonname, sockaddr in raw_addrs:
        if family not in (socket.AF_INET, socket.AF_INET6):
            raise OAuthError(f"Disallowed socket family ({family}) for '{bare_host}'.")
        ip_str = str(sockaddr[0])
        if is_literal_loopback:
            try:
                parsed_ip = ipaddress.ip_address(ip_str)
            except ValueError as exc:
                raise OAuthError(f"Invalid resolved loopback IP for '{bare_host}'.") from exc
            if not parsed_ip.is_loopback:
                raise OAuthError(f"Loopback host '{bare_host}' resolved to non-loopback address.")
        elif not is_public_routable_ip(ip_str):
            raise OAuthError(f"DNS rebinding / SSRF protection rejected resolved address for '{bare_host}'.")
        validated.append((family, socktype, proto, sockaddr))
    return validated


def _connect_pinned_socket(
    host: str,
    port: int,
    timeout: Any,
    source_address: tuple[str, int] | None,
    *,
    allow_loopback: bool,
) -> socket.socket:
    """Connect TCP directly to a validated `sockaddr` from a single `getaddrinfo()` call."""
    candidates = _resolve_pinned_addresses(host, port, allow_loopback=allow_loopback)
    last_exc: OSError | None = None
    for family, socktype, proto, sockaddr in candidates:
        sock = socket.socket(family, socktype, proto)
        try:
            if isinstance(timeout, int | float) and not isinstance(timeout, bool):
                sock.settimeout(float(timeout))
            if source_address is not None:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_exc = exc
            sock.close()
    if last_exc is not None:
        raise last_exc
    raise OAuthError(f"No usable resolved address for '{host}'.")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinning DNS resolution to a single validated public IP while preserving SNI."""

    _allow_loopback: ClassVar[bool] = False

    def connect(self) -> None:
        raw_tunnel = getattr(self, "_tunnel_host", None)
        if isinstance(raw_tunnel, str) and raw_tunnel:
            tunnel_host = _normalize_connect_host(raw_tunnel)
            is_literal_loopback = self._allow_loopback and tunnel_host in _LOOPBACK_HOSTS
            if not is_literal_loopback and (
                not tunnel_host
                or tunnel_host == "localhost"
                or tunnel_host.endswith(".localhost")
                or tunnel_host.endswith(".local")
                or EgressValidator._is_ip_literal(tunnel_host)
            ):
                raise OAuthError("Explicit proxy CONNECT target failed host validation.")
            super().connect()
            return

        raw_source = getattr(self, "source_address", None)
        source_addr = raw_source if isinstance(raw_source, tuple) else None
        raw_sock = _connect_pinned_socket(
            self.host,
            self.port,
            self.timeout,
            source_addr,
            allow_loopback=self._allow_loopback,
        )
        raw_ctx = getattr(self, "_context", None)
        ssl_ctx = raw_ctx if isinstance(raw_ctx, ssl.SSLContext) else ssl.create_default_context()
        try:
            self.sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=self.host)
        except BaseException:
            raw_sock.close()
            raise


class _LoopbackPinnedHTTPSConnection(_PinnedHTTPSConnection):
    _allow_loopback: ClassVar[bool] = True


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Plaintext HTTP connection blocking non-loopback targets and pinning loopback sockets."""

    _allow_loopback: ClassVar[bool] = False

    def connect(self) -> None:
        if not self._allow_loopback:
            raise OAuthError("Direct plaintext HTTP connection rejected (fail-closed; HTTPS required).")
        raw_source = getattr(self, "source_address", None)
        source_addr = raw_source if isinstance(raw_source, tuple) else None
        self.sock = _connect_pinned_socket(
            self.host,
            self.port,
            self.timeout,
            source_addr,
            allow_loopback=True,
        )


class _LoopbackPinnedHTTPConnection(_PinnedHTTPConnection):
    _allow_loopback: ClassVar[bool] = True


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPS handler using `_PinnedHTTPSConnection` for connect-time IP pinning."""

    def __init__(
        self,
        *,
        context: ssl.SSLContext | None = None,
        allow_loopback: bool = False,
    ) -> None:
        self._ssl_context = context or ssl.create_default_context()
        super().__init__(context=self._ssl_context)
        self._conn_cls: type[http.client.HTTPSConnection] = (
            _LoopbackPinnedHTTPSConnection if allow_loopback else _PinnedHTTPSConnection
        )

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(self._conn_cls, req, context=self._ssl_context)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    """HTTP handler rejecting plaintext remote HTTP and pinning loopback sockets."""

    def __init__(self, *, allow_loopback: bool = False) -> None:
        super().__init__()
        self._conn_cls: type[http.client.HTTPConnection] = (
            _LoopbackPinnedHTTPConnection if allow_loopback else _PinnedHTTPConnection
        )

    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(self._conn_cls, req)


def build_safe_opener(
    *,
    proxy_url: str | None = None,
    ssl_context: ssl.SSLContext | None = None,
    bypass_ambient_proxy: bool = False,
    allow_loopback_http: bool = False,
) -> urllib.request.OpenerDirector:
    """
    Build a strict `urllib.request.OpenerDirector` that refuses redirects, pins connect-time IPs, and honors proxies.
    """
    handlers: list[urllib.request.BaseHandler] = [
        _NoRedirectHandler(),
        _PinnedHTTPSHandler(
            context=ssl_context or ssl.create_default_context(),
            allow_loopback=allow_loopback_http,
        ),
        _PinnedHTTPHandler(allow_loopback=allow_loopback_http),
    ]
    if proxy_url is not None:
        handlers.append(urllib.request.ProxyHandler({"https": proxy_url, "http": proxy_url}))
    elif bypass_ambient_proxy:
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)
