"""
Loopback-only embedded HTTP server and CLI (`mellyn ui`) for Mellyn Security.

Security properties:
- Binds strictly to `127.0.0.1` (no remote bind option), exclusively: a port already in use is refused
  (`SO_EXCLUSIVEADDRUSE` on Windows, no `SO_REUSEPORT` anywhere).
- Enforces exact `Host` header (`127.0.0.1:<port>` or `localhost:<port>`) against DNS rebinding.
- Rejects query-string credentials (`?code=`, `?token=`, etc.).
- Exchanges a one-time `#code=...` bootstrap fragment via `POST /api/v1/session` into an
  `HttpOnly; SameSite=Strict; Path=/` session cookie and CSRF token.
- Requires session authentication on EVERY `/api/*` route (reads included), plus exact `Origin`
  and `X-Mellyn-CSRF` on all state-changing routes.
- Emits strict CSP (`default-src 'none'; ...`) and hardening headers on every response.
- Caps concurrent TCP connections (`503` JSON when full) and concurrent SSE streams (max 4, `503` JSON).

Stdlib-only, zero explicit `Any`, zero `typing.cast`, absolute imports only.
"""

from __future__ import annotations

import argparse
import contextlib
import hmac
import json
import math
import secrets
import socket
import sys
import threading
import time
import webbrowser
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.message import Message
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Literal, Protocol
from urllib.parse import parse_qsl, unquote, urlparse

from mellyn.core.audit_signing import LedgerVerifier, load_hmac_verifier_from_options
from mellyn.core.audit_storage import LedgerIntegrityError
from mellyn.core.normalize import JsonObject, as_json_object
from mellyn.core.strict_input import StrictJsonError, parse_content_length, strict_json_loads
from mellyn.onboarding import OnboardingError, ServerLaunchSpec, build_cli_stdio_launch_spec
from mellyn.ui.approvals_api import (
    DEFAULT_MAX_APPROVALS_PER_MINUTE,
    DEFAULT_UI_APPROVER_ACTOR,
    MAX_APPROVALS_PER_MINUTE_CAP,
    ApprovalsApiService,
    ApprovalsUiConfigError,
    load_approver_key_from_options,
)
from mellyn.ui.audit_api import LedgerRegistry
from mellyn.ui.onboarding_api import OnboardingApiService

LOOPBACK_HOST: Literal["127.0.0.1"] = "127.0.0.1"
DEFAULT_UI_PORT = 8787
MAX_UI_CONNECTIONS = 32
MAX_SSE_STREAMS = 4
DEFAULT_SOCKET_TIMEOUT_SECONDS = 10.0
DEFAULT_REQUEST_DEADLINE_SECONDS = 30.0
MAX_JSON_BODY_BYTES = 64 * 1024
SESSION_COOKIE_NAME = "mellyn_ui_session"
CSRF_HEADER_NAME = "X-Mellyn-CSRF"
DEFAULT_SESSION_TTL_SECONDS = 3600
MIN_SESSION_TTL_SECONDS = 60
MAX_SESSION_TTL_SECONDS = 28800

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_STATIC_ALLOWLIST: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/approvals.js": ("approvals.js", "application/javascript; charset=utf-8"),
    "/audit.js": ("audit.js", "application/javascript; charset=utf-8"),
    "/onboarding.js": ("onboarding.js", "application/javascript; charset=utf-8"),
}

_FORBIDDEN_QUERY_PARAM_KEYS = frozenset({"code", "token", "auth", "session", "key", "csrf", "hmac", "secret"})
_COOKIE_NAME_RE = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")

_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
)

_SAFE_HTTP_ERRORS: dict[int, str] = {
    int(HTTPStatus.BAD_REQUEST): "Bad request.",
    int(HTTPStatus.UNAUTHORIZED): "Authentication required.",
    int(HTTPStatus.FORBIDDEN): "Forbidden.",
    int(HTTPStatus.NOT_FOUND): "Not found.",
    int(HTTPStatus.METHOD_NOT_ALLOWED): "Method not allowed.",
    int(HTTPStatus.LENGTH_REQUIRED): "Content-Length header is required.",
    int(HTTPStatus.REQUEST_ENTITY_TOO_LARGE): "Request body too large.",
    int(HTTPStatus.REQUEST_URI_TOO_LONG): "Request URI too long.",
    int(HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE): "Request header fields too large.",
    int(HTTPStatus.TOO_MANY_REQUESTS): "Too many requests.",
    int(HTTPStatus.BAD_GATEWAY): "Upstream service unavailable.",
    int(HTTPStatus.SERVICE_UNAVAILABLE): "Service busy.",
    int(HTTPStatus.HTTP_VERSION_NOT_SUPPORTED): "HTTP version not supported.",
}


class _ReadableBinaryStream(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


ExtraApiHandler = Callable[[str, str, JsonObject], tuple[int, JsonObject] | None]


def _format_epoch_utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True, slots=True)
class UiSession:
    """Authenticated browser session bound to an `HttpOnly` cookie, CSRF token, and finite TTL."""

    session_id: str
    csrf_token: str
    created_monotonic: float
    expires_monotonic: float
    expires_epoch: float


class UiSessionManager:
    """
    Thread-safe one-time bootstrap code + expiring session cookie + CSRF token manager.

    Once the bootstrap code has been used and every session has expired or logged out, a fresh single-use code is
    issued and handed to `on_reissue` (the CLI prints the new sign-in link to the operator's terminal). A code is
    never reissued while any session is still active, so an unauthenticated request cannot mint a second session.
    """

    def __init__(
        self,
        *,
        bootstrap_code: str | None = None,
        session_ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        on_reissue: Callable[[str], None] | None = None,
    ) -> None:
        if (
            isinstance(session_ttl_seconds, bool)
            or not isinstance(session_ttl_seconds, int | float)
            or not math.isfinite(float(session_ttl_seconds))
            or float(session_ttl_seconds) <= 0.0
            or float(session_ttl_seconds) > MAX_SESSION_TTL_SECONDS
        ):
            raise ValueError(f"session_ttl_seconds must be > 0 and <= {MAX_SESSION_TTL_SECONDS}.")
        self._lock = threading.Lock()
        self._bootstrap_code: str | None = bootstrap_code or secrets.token_urlsafe(32)
        self._bootstrap_consumed = False
        self._session_ttl_seconds = float(session_ttl_seconds)
        self._clock = clock
        self._wall_clock = wall_clock
        self._sessions: dict[str, UiSession] = {}
        self._on_reissue = on_reissue

    def _sweep_expired_locked(self, now_mono: float) -> None:
        for sid in [sid for sid, sess in self._sessions.items() if now_mono >= sess.expires_monotonic]:
            self._sessions.pop(sid, None)

    def _reissue_if_idle_locked(self) -> str | None:
        if not self._bootstrap_consumed or self._sessions:
            return None
        self._bootstrap_code = secrets.token_urlsafe(32)
        self._bootstrap_consumed = False
        return self._bootstrap_code

    def _announce(self, code: str | None) -> None:
        if code is not None and self._on_reissue is not None:
            self._on_reissue(code)

    @property
    def session_ttl_seconds(self) -> float:
        return self._session_ttl_seconds

    @property
    def bootstrap_code(self) -> str | None:
        with self._lock:
            return None if self._bootstrap_consumed else self._bootstrap_code

    def exchange_bootstrap(self, candidate: str) -> UiSession | None:
        """Verify and consume the one-time bootstrap code, returning a fresh `UiSession` or `None`."""
        if not isinstance(candidate, str) or not candidate:
            return None
        with self._lock:
            if self._bootstrap_consumed or self._bootstrap_code is None:
                return None
            if not hmac.compare_digest(candidate, self._bootstrap_code):
                return None
            self._bootstrap_consumed = True
            self._bootstrap_code = None
            now_mono = self._clock()
            now_wall = self._wall_clock()
            session = UiSession(
                session_id=secrets.token_urlsafe(32),
                csrf_token=secrets.token_urlsafe(32),
                created_monotonic=now_mono,
                expires_monotonic=now_mono + self._session_ttl_seconds,
                expires_epoch=now_wall + self._session_ttl_seconds,
            )
            self._sessions[session.session_id] = session
            return session

    def authenticate_cookie(self, cookie_header: str | None) -> UiSession | None:
        """Validate `mellyn_ui_session` cookie using constant-time digest comparison and enforce expiry."""
        candidate = _extract_cookie(cookie_header, SESSION_COOKIE_NAME) if cookie_header else None
        matched: UiSession | None = None
        with self._lock:
            # Sweep on every request, cookie or not: browsers drop the cookie at Max-Age, so the request that
            # follows an expiry usually carries none, and it must still trigger the replacement sign-in link.
            self._sweep_expired_locked(self._clock())
            if candidate:
                for sid, sess in self._sessions.items():
                    if hmac.compare_digest(candidate, sid):
                        matched = sess
            reissued = self._reissue_if_idle_locked()
        self._announce(reissued)
        return matched

    def is_active(self, session_id: str) -> bool:
        """Return True iff `session_id` is still registered and unexpired."""
        with self._lock:
            sess = self._sessions.get(session_id)
            active = sess is not None and self._clock() < sess.expires_monotonic
            if sess is not None and not active:
                self._sessions.pop(session_id, None)
            reissued = self._reissue_if_idle_locked()
        self._announce(reissued)
        return active

    def remaining_seconds(self, session: UiSession) -> int:
        return max(0, int(session.expires_monotonic - self._clock()))

    @staticmethod
    def validate_csrf(session: UiSession, token: str | None) -> bool:
        if not token:
            return False
        return hmac.compare_digest(token, session.csrf_token)

    def revoke_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)
            reissued = self._reissue_if_idle_locked()
        self._announce(reissued)


def _extract_cookie(header: str, target_name: str) -> str | None:
    for raw_part in header.split(";"):
        part = raw_part.strip()
        if "=" not in part:
            continue
        name, _, value = part.partition("=")
        clean_name = name.strip()
        if not clean_name or any(ch not in _COOKIE_NAME_RE for ch in clean_name):
            continue
        if clean_name == target_name:
            clean_val = value.strip()
            if len(clean_val) >= 2 and clean_val.startswith('"') and clean_val.endswith('"'):
                clean_val = clean_val[1:-1]
            return clean_val or None
    return None


def _read_bounded_body(
    headers: Message,
    rfile: _ReadableBinaryStream,
    *,
    max_bytes: int,
    require_content_length: bool = False,
) -> tuple[bytes | None, HTTPStatus | None, str | None]:
    if headers.get("Transfer-Encoding") is not None:
        return None, HTTPStatus.BAD_REQUEST, "Transfer-Encoding is not supported."
    cl_values = headers.get_all("Content-Length") or []
    if len(cl_values) > 1:
        return None, HTTPStatus.BAD_REQUEST, "Duplicate Content-Length header is forbidden."
    if not cl_values:
        if require_content_length:
            return None, HTTPStatus.LENGTH_REQUIRED, "Content-Length header is required."
        return b"", None, None
    length = parse_content_length(cl_values[0])
    if length is None:
        return None, HTTPStatus.BAD_REQUEST, "Invalid Content-Length header."
    if length > max_bytes:
        return None, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body exceeds maximum size."
    if length == 0:
        return b"", None, None
    body = rfile.read(length)
    if len(body) != length:
        return None, HTTPStatus.BAD_REQUEST, "Incomplete request body."
    return body, None, None


def _build_raw_503_response() -> bytes:
    body = json.dumps({"error": "Too many concurrent connections."}).encode("utf-8")
    lines = [
        b"HTTP/1.1 503 Service Unavailable",
        b"Content-Type: application/json; charset=utf-8",
        f"Content-Length: {len(body)}".encode("ascii"),
        b"Cache-Control: no-store",
        b"Connection: close",
    ]
    for name, value in _SECURITY_HEADERS:
        lines.append(f"{name}: {value}".encode("ascii"))
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


def _is_valid_loopback_host_header(host_header: str | None, actual_port: int) -> bool:
    if not host_header:
        return False
    clean = host_header.strip().lower()
    return clean in (f"127.0.0.1:{actual_port}", f"localhost:{actual_port}")


def _is_valid_loopback_origin(origin_header: str | None, actual_port: int) -> bool:
    if not origin_header:
        return False
    clean = origin_header.strip().lower()
    return clean in (f"http://127.0.0.1:{actual_port}", f"http://localhost:{actual_port}")


class MellynUiServer(ThreadingHTTPServer):
    """Bounded, loopback-only threading HTTP server for `mellyn ui`."""

    daemon_threads = True
    # On Windows `SO_REUSEADDR` lets a second socket bind a port that is already listening, so a
    # second `mellyn ui` (or another local process) could silently share the port and receive the
    # bootstrap `POST`. Windows binds exclusively instead (see `server_bind`); POSIX `SO_REUSEADDR`
    # only permits rebinding over `TIME_WAIT` and never a second listener.
    allow_reuse_address = sys.platform != "win32"
    allow_reuse_port = False

    def __init__(
        self,
        *,
        registry: LedgerRegistry,
        host: str = LOOPBACK_HOST,
        port: int = DEFAULT_UI_PORT,
        bootstrap_code: str | None = None,
        max_connections: int = MAX_UI_CONNECTIONS,
        max_sse_streams: int = MAX_SSE_STREAMS,
        request_deadline_seconds: float = DEFAULT_REQUEST_DEADLINE_SECONDS,
        sse_poll_interval: float = 0.5,
        sse_heartbeat_interval: float = 15.0,
        extra_api_handler: ExtraApiHandler | None = None,
        has_onboarding: bool = False,
        approvals_api_handler: ExtraApiHandler | None = None,
        has_approvals: bool = False,
        default_tab: Literal["audit", "onboarding", "approvals"] = "audit",
        session_ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        on_sign_in_reissued: Callable[[str], None] | None = None,
    ) -> None:
        if host != LOOPBACK_HOST:
            raise ValueError(f"Mellyn UI server may bind ONLY to {LOOPBACK_HOST!r}, refusing {host!r}.")
        if isinstance(port, bool) or not isinstance(port, int) or port < 0 or port > 65535:
            raise ValueError(f"Invalid TCP port: {port!r}.")
        if max_connections <= 0:
            raise ValueError("max_connections must be positive.")
        if max_sse_streams <= 0:
            raise ValueError("max_sse_streams must be positive.")
        if request_deadline_seconds <= 0:
            raise ValueError("request_deadline_seconds must be positive.")

        self.registry = registry
        self._on_sign_in_reissued = on_sign_in_reissued
        self.sessions = UiSessionManager(
            bootstrap_code=bootstrap_code,
            session_ttl_seconds=session_ttl_seconds,
            clock=clock,
            wall_clock=wall_clock,
            on_reissue=self._announce_reissued_code,
        )
        self._conn_semaphore = threading.BoundedSemaphore(max_connections)
        self._sse_semaphore = threading.BoundedSemaphore(max_sse_streams)
        self.request_deadline_seconds = float(request_deadline_seconds)
        self.sse_poll_interval = float(sse_poll_interval)
        self.sse_heartbeat_interval = float(sse_heartbeat_interval)
        self.stop_event = threading.Event()
        self.extra_api_handler = extra_api_handler
        self.has_onboarding = bool(has_onboarding or extra_api_handler is not None)
        self.approvals_api_handler = approvals_api_handler
        self.has_approvals = bool(has_approvals or approvals_api_handler is not None)
        if default_tab not in ("audit", "onboarding", "approvals"):
            raise ValueError(f"Invalid default_tab: {default_tab!r}.")
        if default_tab == "approvals" and not self.has_approvals:
            raise ValueError("default_tab='approvals' requires approvals to be enabled.")
        self.default_tab: Literal["audit", "onboarding", "approvals"] = default_tab
        super().__init__((host, port), _MellynUiRequestHandler)

    def server_bind(self) -> None:
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    @property
    def actual_port(self) -> int:
        return int(self.server_address[1])

    def _announce_reissued_code(self, code: str) -> None:
        if self._on_sign_in_reissued is not None:
            self._on_sign_in_reissued(f"http://{LOOPBACK_HOST}:{self.actual_port}/#code={code}")

    @property
    def launch_url(self) -> str:
        code = self.sessions.bootstrap_code
        base = f"http://{LOOPBACK_HOST}:{self.actual_port}/"
        return f"{base}#code={code}" if code is not None else base

    def process_request(self, request: socket.socket | tuple[bytes, socket.socket], client_address: object) -> None:
        if not self._conn_semaphore.acquire(blocking=False):
            if isinstance(request, socket.socket):
                with contextlib.suppress(OSError):
                    request.settimeout(0.05)
                    request.sendall(_build_raw_503_response())
                    request.shutdown(socket.SHUT_WR)
                    # Drain one bounded chunk of queued request bytes (RFC 7230 §6.6) so Windows closes
                    # with FIN rather than RST while the client is reading the 503 JSON response.
                    request.recv(4096)
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conn_semaphore.release()
            raise

    def process_request_thread(
        self, request: socket.socket | tuple[bytes, socket.socket], client_address: object
    ) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_semaphore.release()

    def handle_error(self, request: socket.socket | tuple[bytes, socket.socket], client_address: object) -> None:
        del request, client_address
        _, exc, _ = sys.exc_info()
        if isinstance(exc, BrokenPipeError | ConnectionResetError | ConnectionAbortedError):
            return
        sys.stderr.write(f"mellyn ui: unhandled request error: {exc}\n")

    def shutdown(self) -> None:
        self.stop_event.set()
        super().shutdown()

    def server_close(self) -> None:
        self.stop_event.set()
        super().server_close()


class _MellynUiRequestHandler(BaseHTTPRequestHandler):
    server: MellynUiServer
    timeout = DEFAULT_SOCKET_TIMEOUT_SECONDS
    protocol_version = "HTTP/1.1"

    def version_string(self) -> str:
        return "mellyn-ui"

    def log_message(self, format: str, *args: object) -> None:
        del format, args

    def setup(self) -> None:
        super().setup()
        self._deadline_timer = threading.Timer(self.server.request_deadline_seconds, self._expire_connection)
        self._deadline_timer.daemon = True
        self._deadline_timer.start()

    def _expire_connection(self) -> None:
        with contextlib.suppress(OSError):
            self.connection.shutdown(socket.SHUT_RDWR)

    def finish(self) -> None:
        self._deadline_timer.cancel()
        with contextlib.suppress(OSError):
            super().finish()

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        if getattr(self, "request_version", "") == "HTTP/0.9":
            self.request_version = "HTTP/1.1"
            self.send_error(int(HTTPStatus.BAD_REQUEST), "HTTP/0.9 is not supported.")
            self.close_connection = True
            return False
        return True

    def _write_security_headers(self, *, cache_control: str) -> None:
        for name, value in _SECURITY_HEADERS:
            self.send_header(name, value)
        self.send_header("Cache-Control", cache_control)
        self.send_header("Connection", "close")

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        del message, explain
        effective_code = (
            int(HTTPStatus.METHOD_NOT_ALLOWED) if int(code) == int(HTTPStatus.NOT_IMPLEMENTED) else int(code)
        )
        safe_msg = _SAFE_HTTP_ERRORS.get(effective_code, "Invalid request.")
        if getattr(self, "request_version", "") == "HTTP/0.9":
            self.request_version = "HTTP/1.1"
        payload = json.dumps({"error": safe_msg}).encode("utf-8")
        self.send_response(effective_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self._write_security_headers(cache_control="no-store")
        if effective_code == int(HTTPStatus.METHOD_NOT_ALLOWED):
            self.send_header("Allow", "GET, POST")
        self.end_headers()
        if getattr(self, "command", None) != "HEAD" and effective_code not in (
            int(HTTPStatus.NO_CONTENT),
            int(HTTPStatus.NOT_MODIFIED),
        ):
            with contextlib.suppress(BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                self.wfile.write(payload)
        self.close_connection = True

    def _send_json(
        self,
        status: int | HTTPStatus,
        body: JsonObject,
        *,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        payload = (json.dumps(body, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for name, value in extra_headers:
            self.send_header(name, value)
        self._write_security_headers(cache_control="no-store")
        self.end_headers()
        if self.command != "HEAD":
            with contextlib.suppress(BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                self.wfile.write(payload)
        self.close_connection = True

    def _send_bytes(
        self,
        status: int | HTTPStatus,
        content_type: str,
        payload: bytes,
        *,
        cache_control: str = "no-store",
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        for name, value in extra_headers:
            self.send_header(name, value)
        self._write_security_headers(cache_control=cache_control)
        self.end_headers()
        if self.command != "HEAD":
            with contextlib.suppress(BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                self.wfile.write(payload)
        self.close_connection = True

    def _preflight(self) -> tuple[str, list[tuple[str, str]]] | None:
        """Enforce Host validation and reject query-string credentials on every request."""
        if not _is_valid_loopback_host_header(self.headers.get("Host"), self.server.actual_port):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host header."})
            return None

        parsed = urlparse(self.path)
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        for key, _ in query_pairs:
            if key.lower() in _FORBIDDEN_QUERY_PARAM_KEYS:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Credentials in query string are forbidden."})
                return None

        clean_path = unquote(parsed.path)
        if "\x00" in clean_path or "\\" in clean_path:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed request path."})
            return None
        return parsed.path, query_pairs

    def _require_cookie_session(self) -> UiSession | None:
        cookie_header = self.headers.get("Cookie")
        session = self.server.sessions.authenticate_cookie(cookie_header)
        if session is None:
            extra_headers: tuple[tuple[str, str], ...] = ()
            if cookie_header and _extract_cookie(cookie_header, SESSION_COOKIE_NAME):
                cleared = f"{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                extra_headers = (("Set-Cookie", cleared),)
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Authentication required or session expired."},
                extra_headers=extra_headers,
            )
            return None
        return session

    def _session_payload(self, session: UiSession) -> JsonObject:
        return {
            "authenticated": True,
            "csrf_token": session.csrf_token,
            "expires_at": _format_epoch_utc(session.expires_epoch),
            "ttl_seconds": self.server.sessions.remaining_seconds(session),
            "default_tab": self.server.default_tab,
            "capabilities": {
                "audit": True,
                "onboarding": self.server.has_onboarding,
                "approvals": self.server.has_approvals,
            },
        }

    def _require_write_csrf_and_origin(self, session: UiSession) -> bool:
        if not _is_valid_loopback_origin(self.headers.get("Origin"), self.server.actual_port):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid or missing Origin header."})
            return False
        if not self.server.sessions.validate_csrf(session, self.headers.get(CSRF_HEADER_NAME)):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid or missing CSRF token."})
            return False
        return True

    def _read_json_body(self, *, require_content_length: bool) -> JsonObject | None:
        raw, err_status, err_msg = _read_bounded_body(
            self.headers,
            self.rfile,
            max_bytes=MAX_JSON_BODY_BYTES,
            require_content_length=require_content_length,
        )
        if err_status is not None or raw is None:
            self._send_json(err_status or HTTPStatus.BAD_REQUEST, {"error": err_msg or "Invalid request body."})
            return None
        if not raw:
            return {}
        try:
            parsed = strict_json_loads(raw)
        except (UnicodeDecodeError, StrictJsonError, ValueError, TypeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed or non-strict JSON body."})
            return None
        if not isinstance(parsed, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON request body must be an object."})
            return None
        return as_json_object(parsed)

    def _serve_static(self, path: str) -> None:
        target = _STATIC_ALLOWLIST.get(path)
        if target is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
            return
        filename, content_type = target
        asset_path = (_STATIC_DIR / filename).resolve()
        if asset_path.parent != _STATIC_DIR or not asset_path.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Static asset unavailable."})
            return
        try:
            raw = asset_path.read_bytes()
        except OSError:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Failed to read static asset."})
            return
        self._send_bytes(HTTPStatus.OK, content_type, raw, cache_control="no-cache")

    def _handle_sse_stream(self, ledger_id: str, session_id: str) -> None:
        iterator = self.server.registry.stream_ledger_events(
            ledger_id,
            stop_event=self.server.stop_event,
            poll_interval=self.server.sse_poll_interval,
            heartbeat_interval=self.server.sse_heartbeat_interval,
        )
        if iterator is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown ledger ID."})
            return

        if not self.server._sse_semaphore.acquire(blocking=False):
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Too many concurrent live-tail streams."})
            return

        try:
            self._deadline_timer.cancel()
            with contextlib.suppress(OSError):
                self.connection.settimeout(None)
            self.send_response(int(HTTPStatus.OK))
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("X-Accel-Buffering", "no")
            self._write_security_headers(cache_control="no-store")
            self.end_headers()
            self.close_connection = True

            for event_name, payload in iterator:
                if self.server.stop_event.is_set():
                    break
                if not self.server.sessions.is_active(session_id):
                    self.wfile.write(b'event: session_expired\ndata: {"reason": "UI session expired."}\n\n')
                    self.wfile.flush()
                    break
                if event_name == "heartbeat":
                    frame = b": heartbeat\n\n"
                else:
                    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
                    frame = f"event: {event_name}\ndata: {serialized}\n\n".encode()
                self.wfile.write(frame)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.server._sse_semaphore.release()

    def do_GET(self) -> None:
        preflight = self._preflight()
        if preflight is None:
            return
        path, query_pairs = preflight

        raw_body, err_status, err_msg = _read_bounded_body(self.headers, self.rfile, max_bytes=0)
        if err_status is not None or raw_body:
            self._send_json(err_status or HTTPStatus.BAD_REQUEST, {"error": err_msg or "GET body is not allowed."})
            return

        if not path.startswith("/api/"):
            self._serve_static(path)
            return

        session = self._require_cookie_session()
        if session is None:
            return

        if path == "/api/v1/session":
            self._send_json(HTTPStatus.OK, self._session_payload(session))
            return

        if path == "/api/v1/ledgers":
            self._send_json(HTTPStatus.OK, self.server.registry.list_ledgers())
            return

        if path.startswith("/api/v1/ledgers/"):
            parts = path.split("/")
            # Expected: ["", "api", "v1", "ledgers", "<ledger_id>", "<action>"]
            if len(parts) != 6 or not parts[4]:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
                return
            ledger_id = unquote(parts[4])
            action = parts[5]
            if action == "verify":
                result = self.server.registry.verify_ledger(ledger_id)
                if result is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown ledger ID."})
                    return
                self._send_json(HTTPStatus.OK, result)
                return
            if action == "report":
                report = self.server.registry.get_report(ledger_id)
                if report is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown ledger ID."})
                    return
                self._send_json(HTTPStatus.OK, report)
                return
            if action == "export":
                fmt_values = [val for k, val in query_pairs if k == "format"]
                fmt = fmt_values[0] if len(fmt_values) == 1 else ""
                if fmt not in ("md", "json"):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Query parameter 'format' must be 'md' or 'json'."},
                    )
                    return
                exported = self.server.registry.export_report(ledger_id, fmt)
                if exported is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown ledger ID."})
                    return
                content_type, body, filename, _ = exported
                self._send_bytes(
                    HTTPStatus.OK,
                    content_type,
                    body,
                    cache_control="no-store",
                    extra_headers=(("Content-Disposition", f'attachment; filename="{filename}"'),),
                )
                return
            if action == "stream":
                self._handle_sse_stream(ledger_id, session.session_id)
                return

        if self.server.extra_api_handler is not None:
            handled = self.server.extra_api_handler("GET", path, {})
            if handled is not None:
                status_code, resp_body = handled
                self._send_json(status_code, resp_body)
                return

        if self.server.approvals_api_handler is not None:
            handled_apr = self.server.approvals_api_handler("GET", path, {})
            if handled_apr is not None:
                status_code, resp_body = handled_apr
                self._send_json(status_code, resp_body)
                return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def do_HEAD(self) -> None:
        preflight = self._preflight()
        if preflight is None:
            return
        path, _ = preflight
        if not path.startswith("/api/"):
            self._serve_static(path)
            return
        session = self._require_cookie_session()
        if session is None:
            return
        self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "HEAD is not supported on API routes."})

    def do_POST(self) -> None:
        preflight = self._preflight()
        if preflight is None:
            return
        path, _ = preflight

        if path == "/api/v1/session":
            if not _is_valid_loopback_origin(self.headers.get("Origin"), self.server.actual_port):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid or missing Origin header."})
                return
            body = self._read_json_body(require_content_length=True)
            if body is None:
                return
            if set(body.keys()) != {"code"}:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Session bootstrap requires exact key {'code'}."})
                return
            code = body["code"]
            if not isinstance(code, str) or not code:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'code' must be a non-empty string."})
                return
            session = self.server.sessions.exchange_bootstrap(code)
            if session is None:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid or already used bootstrap code."})
                return
            max_age = max(1, int(self.server.sessions.session_ttl_seconds))
            cookie_val = (
                f"{SESSION_COOKIE_NAME}={session.session_id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}"
            )
            self._send_json(
                HTTPStatus.OK,
                self._session_payload(session),
                extra_headers=(("Set-Cookie", cookie_val),),
            )
            return

        session = self._require_cookie_session()
        if session is None:
            return
        if not self._require_write_csrf_and_origin(session):
            return

        body = self._read_json_body(require_content_length=True)
        if body is None:
            return

        if path == "/api/v1/session/logout":
            self.server.sessions.revoke_session(session.session_id)
            cleared = f"{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            self._send_json(
                HTTPStatus.OK,
                {"authenticated": False},
                extra_headers=(("Set-Cookie", cleared),),
            )
            return

        if self.server.extra_api_handler is not None:
            handled = self.server.extra_api_handler("POST", path, body)
            if handled is not None:
                status_code, resp_body = handled
                self._send_json(status_code, resp_body)
                return

        if self.server.approvals_api_handler is not None:
            handled_apr = self.server.approvals_api_handler("POST", path, body)
            if handled_apr is not None:
                status_code, resp_body = handled_apr
                self._send_json(status_code, resp_body)
                return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def do_PUT(self) -> None:
        self._reject_unsupported_method()

    def do_PATCH(self) -> None:
        self._reject_unsupported_method()

    def do_DELETE(self) -> None:
        self._reject_unsupported_method()

    def do_OPTIONS(self) -> None:
        self._reject_unsupported_method()

    def _reject_unsupported_method(self) -> None:
        preflight = self._preflight()
        if preflight is None:
            return
        path, _ = preflight
        if path.startswith("/api/"):
            session = self._require_cookie_session()
            if session is None:
                return
            if not self._require_write_csrf_and_origin(session):
                return
        self._send_json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {"error": "Method not allowed."},
            extra_headers=(("Allow", "GET, POST"),),
        )


def _print_reissued_sign_in(url: str) -> None:
    sys.stdout.write(f"mellyn ui: browser session ended. New single-use sign-in link:\n  {url}\n")
    sys.stdout.flush()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mellyn ui",
        description="Launch the loopback-only Mellyn Audit & Incident Explorer web UI (127.0.0.1 only).",
    )
    parser.add_argument(
        "--audit-dir",
        dest="audit_dirs",
        type=Path,
        action="append",
        default=[],
        help="Directory to scan safely for audit *.jsonl files (repeatable).",
    )
    parser.add_argument(
        "--audit-log",
        dest="audit_logs",
        type=Path,
        action="append",
        default=[],
        help="Explicit audit *.jsonl file to expose (repeatable).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Optional Mellyn TOML config file (resolves [audit].log_path / [runtime].audit_log).",
    )
    parser.add_argument(
        "--checkpoint",
        type=Path,
        default=None,
        help="Optional monotonic checkpoint JSON file used to verify tail completeness.",
    )
    parser.add_argument(
        "--hmac-key-file",
        type=Path,
        default=None,
        help="Optional HMAC-SHA256 verification key file (loaded server-side; never sent to browser).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_UI_PORT,
        help=f"Loopback TCP port on 127.0.0.1 (default: {DEFAULT_UI_PORT}; 0 picks an ephemeral port).",
    )
    parser.add_argument(
        "--no-open",
        action="store_true",
        help="Print the authenticated URL without attempting to open a system browser.",
    )
    parser.add_argument(
        "--inspect",
        metavar="NAME",
        default=None,
        help=(
            "Register one session-only stdio MCP server NAME for read-only onboarding inspection "
            "(requires '-- <argv...>')."
        ),
    )
    parser.add_argument(
        "--session-ttl",
        type=int,
        default=DEFAULT_SESSION_TTL_SECONDS,
        help=(
            f"Browser UI session lifetime in seconds ({MIN_SESSION_TTL_SECONDS}..{MAX_SESSION_TTL_SECONDS}, "
            f"default: {DEFAULT_SESSION_TTL_SECONDS})."
        ),
    )
    parser.add_argument(
        "--approval-url",
        default=None,
        help=(
            "Opt-in loopback approval server URL (http://127.0.0.1:<port>) to enable the "
            "Approvals tab (read-the-call confirmation). Disabled (read-only) by default."
        ),
    )
    parser.add_argument(
        "--approver-key-file",
        type=Path,
        default=None,
        help="Path to a non-symlink file holding the approver API key for --approval-url.",
    )
    parser.add_argument(
        "--approver-key-env",
        default=None,
        help=(
            "Name of the environment variable holding the approver API key for --approval-url. Prefer "
            "--approver-key-file: an agent launched from the same shell would inherit the variable."
        ),
    )
    parser.add_argument(
        "--approver-actor",
        default=DEFAULT_UI_APPROVER_ACTOR,
        help=(
            "Approver identity recorded for browser decisions, always as 'ui:<actor>' "
            f"(default: {DEFAULT_UI_APPROVER_ACTOR})."
        ),
    )
    parser.add_argument(
        "--goal",
        default=None,
        help=(
            "Optional operator-supplied session goal used for UNSEEN IN GOAL checks in the Approvals tab "
            "(requires --approval-url)."
        ),
    )
    parser.add_argument(
        "--max-approvals-per-minute",
        type=int,
        default=DEFAULT_MAX_APPROVALS_PER_MINUTE,
        help=(
            f"Per-minute browser approval rate limit (1..{MAX_APPROVALS_PER_MINUTE_CAP}, "
            f"default: {DEFAULT_MAX_APPROVALS_PER_MINUTE})."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `mellyn ui`."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if "--" in raw_argv:
        sep_idx = raw_argv.index("--")
        ui_argv = raw_argv[:sep_idx]
        inspect_argv = raw_argv[sep_idx + 1 :]
        has_separator = True
    else:
        ui_argv = raw_argv
        inspect_argv = []
        has_separator = False

    parser = _build_parser()
    args = parser.parse_args(ui_argv)

    launch_spec: ServerLaunchSpec | None = None
    if args.inspect is not None:
        if not has_separator or not inspect_argv:
            sys.stderr.write("mellyn ui: --inspect NAME requires '-- <command...>' arguments.\n")
            return 2
        try:
            launch_spec = build_cli_stdio_launch_spec(args.inspect, inspect_argv)
        except OnboardingError as exc:
            sys.stderr.write(f"mellyn ui: {exc}\n")
            return 2
    elif has_separator:
        sys.stderr.write("mellyn ui: '-- <command...>' requires '--inspect NAME'.\n")
        return 2

    if args.session_ttl < MIN_SESSION_TTL_SECONDS or args.session_ttl > MAX_SESSION_TTL_SECONDS:
        sys.stderr.write(
            f"mellyn ui: --session-ttl must be between {MIN_SESSION_TTL_SECONDS} and "
            f"{MAX_SESSION_TTL_SECONDS} seconds.\n"
        )
        return 2

    if args.max_approvals_per_minute < 1 or args.max_approvals_per_minute > MAX_APPROVALS_PER_MINUTE_CAP:
        sys.stderr.write(
            f"mellyn ui: --max-approvals-per-minute must be between 1 and {MAX_APPROVALS_PER_MINUTE_CAP}.\n"
        )
        return 2

    has_key_opt = args.approver_key_file is not None or args.approver_key_env is not None
    if args.approval_url is not None and not has_key_opt:
        sys.stderr.write("mellyn ui: --approval-url requires --approver-key-file or --approver-key-env.\n")
        return 2
    if args.approval_url is None and has_key_opt:
        sys.stderr.write("mellyn ui: --approver-key-file / --approver-key-env require --approval-url.\n")
        return 2
    if args.approver_key_file is not None and args.approver_key_env is not None:
        sys.stderr.write("mellyn ui: specify either --approver-key-file or --approver-key-env, not both.\n")
        return 2
    if args.goal is not None and args.approval_url is None:
        sys.stderr.write("mellyn ui: --goal requires --approval-url.\n")
        return 2

    approvals_service: ApprovalsApiService | None = None
    if args.approval_url is not None:
        try:
            approver_key = load_approver_key_from_options(
                key_file=args.approver_key_file,
                key_env=args.approver_key_env,
            )
            approvals_service = ApprovalsApiService(
                approval_url=args.approval_url,
                approver_key=approver_key,
                default_actor=args.approver_actor,
                default_goal=args.goal,
                max_approvals_per_minute=int(args.max_approvals_per_minute),
            )
        except (ApprovalsUiConfigError, ValueError) as exc:
            sys.stderr.write(f"mellyn ui: {exc}\n")
            return 2

    verifier: LedgerVerifier | None
    try:
        verifier = (
            load_hmac_verifier_from_options(key_file=args.hmac_key_file)
            if args.hmac_key_file is not None
            else load_hmac_verifier_from_options()
        )
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"mellyn ui: {exc}\n")
        return 2

    audit_dirs = list(args.audit_dirs)
    has_explicit_audit = bool(args.audit_logs or audit_dirs)
    if not args.audit_logs and not audit_dirs and args.config is None:
        audit_dirs.append(Path.cwd())

    default_tab: Literal["audit", "onboarding", "approvals"] = (
        "approvals" if approvals_service is not None and not has_explicit_audit and args.inspect is None else "audit"
    )

    try:
        registry = LedgerRegistry(
            audit_logs=tuple(args.audit_logs),
            audit_dirs=tuple(audit_dirs),
            checkpoint_path=args.checkpoint,
            verifier=verifier,
            config_path=args.config,
        )
        onboarding_service = OnboardingApiService(
            config_path=args.config,
            session_launch_spec=launch_spec,
        )
        server = MellynUiServer(
            registry=registry,
            port=int(args.port),
            extra_api_handler=onboarding_service.handle_request,
            has_onboarding=True,
            approvals_api_handler=approvals_service.handle_request if approvals_service is not None else None,
            has_approvals=approvals_service is not None,
            default_tab=default_tab,
            session_ttl_seconds=int(args.session_ttl),
            on_sign_in_reissued=_print_reissued_sign_in,
        )
    except (LedgerIntegrityError, OnboardingError, ApprovalsUiConfigError, ValueError, OSError) as exc:
        sys.stderr.write(f"mellyn ui: {exc}\n")
        return 2

    url = server.launch_url
    sys.stdout.write(f"Mellyn Audit Explorer running (loopback only) at:\n  {url}\n")
    sys.stdout.flush()
    if not args.no_open:
        with contextlib.suppress(Exception):
            webbrowser.open(url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


__all__ = [
    "CSRF_HEADER_NAME",
    "DEFAULT_SESSION_TTL_SECONDS",
    "DEFAULT_UI_PORT",
    "LOOPBACK_HOST",
    "MAX_SESSION_TTL_SECONDS",
    "MAX_SSE_STREAMS",
    "MAX_UI_CONNECTIONS",
    "MIN_SESSION_TTL_SECONDS",
    "MellynUiServer",
    "SESSION_COOKIE_NAME",
    "UiSession",
    "UiSessionManager",
    "main",
]
