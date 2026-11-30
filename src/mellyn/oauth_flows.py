"""
Stdlib OAuth 2.1 metadata discovery (RFC 9728 / RFC 8414), PKCE (RFC 7636), and token grant flows.

Builds on `mellyn.safe_http` (`oauth_client -> oauth_flows -> safe_http`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from mellyn.core.strict_input import StrictJsonError, strict_json_loads
from mellyn.safe_http import (
    _CONTROL_CHARS_RE,
    OAuthError,
    build_safe_opener,
    canonical_resource_uri,
    read_bounded_bytes,
    validate_outbound_url,
)

MAX_OAUTH_RESPONSE_BYTES = 1_048_576
DEFAULT_OAUTH_TIMEOUT_SECONDS = 15.0
DEFAULT_PKCE_TIMEOUT_SECONDS = 120.0

_AUTH_PARAM_RE = re.compile(r'([A-Za-z0-9_.-]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))')


def _origin_tuple(raw_url: str) -> tuple[str, str]:
    parsed = urllib.parse.urlparse(raw_url.strip())
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    return parsed.scheme.lower(), f"{host}:{port}"


def _well_known_urls(base_url: str, suffix_name: str) -> tuple[str, ...]:
    parsed = urllib.parse.urlparse(canonical_resource_uri(base_url))
    path = parsed.path.rstrip("/")
    origin = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))
    if not path:
        return (f"{origin}/.well-known/{suffix_name}",)
    return (
        f"{origin}/.well-known/{suffix_name}{path}",
        f"{origin}/.well-known/{suffix_name}",
    )


def parse_www_authenticate_bearer(header_value: str) -> dict[str, str]:
    """Extract Bearer challenge parameters from a `WWW-Authenticate` header."""
    if not isinstance(header_value, str):
        return {}
    stripped = header_value.strip()
    if not stripped.lower().startswith("bearer"):
        return {}
    tail = stripped[len("bearer") :].strip()
    if not tail:
        return {}
    params: dict[str, str] = {}
    for match in _AUTH_PARAM_RE.finditer(tail):
        key = match.group(1).lower()
        val = match.group(2) if match.group(2) is not None else (match.group(3) or "")
        params[key] = val
    return params


@dataclass(frozen=True)
class OAuthToken:
    """Short-lived OAuth 2.1 access token container (redacts secrets in `__repr__`)."""

    access_token: str
    token_type: str = "Bearer"  # noqa: S105 - OAuth RFC 6750 scheme name
    expires_at: float | None = None
    refresh_token: str | None = None
    scope: str | None = None

    def is_expired(self, now: float | None = None, *, skew_seconds: float = 30.0) -> bool:
        if self.expires_at is None:
            return False
        current = time.time() if now is None else now
        return current >= self.expires_at - skew_seconds

    def __repr__(self) -> str:
        return (
            f"OAuthToken(token_type={self.token_type!r}, expires_at={self.expires_at!r}, "
            f"has_refresh={self.refresh_token is not None}, scope={self.scope!r}, access_token='[REDACTED]')"
        )


def generate_pkce_pair() -> tuple[str, str]:
    """Generate `(code_verifier, code_challenge)` per RFC 7636 using `S256`."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _http_get_json(
    url: str,
    *,
    opener: urllib.request.OpenerDirector,
    timeout: float,
    max_bytes: int = MAX_OAUTH_RESPONSE_BYTES,
) -> dict[str, Any]:
    req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json"})  # noqa: S310 - validated URL
    deadline = time.monotonic() + timeout
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = read_bounded_bytes(resp, max_bytes=max_bytes, deadline=deadline)
    except OAuthError:
        raise
    except urllib.error.HTTPError as exc:
        raise OAuthError(f"Metadata GET '{url}' failed with HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        raise OAuthError(f"Metadata GET '{url}' failed: {exc}") from exc

    try:
        parsed = strict_json_loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, StrictJsonError) as exc:
        raise OAuthError(f"Malformed JSON metadata from '{url}': {exc}") from exc
    if not isinstance(parsed, dict):
        raise OAuthError(f"Metadata from '{url}' must be a JSON object.")
    return parsed


def _fetch_first_metadata(
    candidates: Sequence[str],
    *,
    opener: urllib.request.OpenerDirector,
    timeout: float,
    failure_msg: str,
) -> dict[str, Any]:
    last_err: OAuthError | None = None
    for idx, candidate in enumerate(candidates):
        try:
            return _http_get_json(candidate, opener=opener, timeout=timeout)
        except OAuthError as exc:
            last_err = exc
            if "HTTP 404" in str(exc) and idx < len(candidates) - 1:
                continue
            raise
    raise last_err or OAuthError(failure_msg)


def _validate_as_endpoint(
    raw_url: Any,
    *,
    field_name: str,
    issuer_origin: tuple[str, str],
    allowed_domains: frozenset[str] | None,
    allow_loopback_http: bool,
    require_same_origin: bool,
) -> str:
    if not isinstance(raw_url, str):
        raise OAuthError(f"Authorization server '{field_name}' must be a string.")
    validated = validate_outbound_url(raw_url, allowed_domains=allowed_domains, allow_loopback_http=allow_loopback_http)
    if require_same_origin and _origin_tuple(validated) != issuer_origin:
        raise OAuthError(f"Authorization server '{field_name}' origin does not match issuer.")
    return validated


def discover_protected_resource(
    resource_url: str,
    *,
    allowed_authorization_servers: Sequence[str],
    www_authenticate: str | None = None,
    allowed_domains: frozenset[str] | None = None,
    timeout: float = DEFAULT_OAUTH_TIMEOUT_SECONDS,
    opener: urllib.request.OpenerDirector | None = None,
    allow_loopback_http: bool = False,
) -> tuple[str, tuple[str, ...]]:
    """
    Perform RFC 9728 Protected Resource Metadata discovery and enforce policy-pinned AS selection.

    Raises `OAuthError` if `resource` mismatches or no advertised authorization server is in
    `allowed_authorization_servers` (RFC 9728 mix-up defense).
    """
    canonical_res = validate_outbound_url(
        resource_url, allowed_domains=allowed_domains, allow_loopback_http=allow_loopback_http
    )
    pinned_set = {
        validate_outbound_url(item, allow_loopback_http=allow_loopback_http).rstrip("/")
        for item in allowed_authorization_servers
    }
    if not pinned_set:
        raise OAuthError("allowed_authorization_servers must not be empty.")

    eff_opener = opener or build_safe_opener(
        bypass_ambient_proxy=allow_loopback_http,
        allow_loopback_http=allow_loopback_http,
    )
    candidates: list[str] = []
    if www_authenticate:
        chal = parse_www_authenticate_bearer(www_authenticate)
        meta_uri = chal.get("resource_metadata")
        if meta_uri:
            validated_meta = validate_outbound_url(
                meta_uri, allowed_domains=allowed_domains, allow_loopback_http=allow_loopback_http
            )
            if _origin_tuple(validated_meta) != _origin_tuple(canonical_res):
                raise OAuthError("WWW-Authenticate resource_metadata URL origin does not match MCP server.")
            candidates.append(validated_meta)
    for well_known in _well_known_urls(canonical_res, "oauth-protected-resource"):
        validate_outbound_url(well_known, allowed_domains=allowed_domains, allow_loopback_http=allow_loopback_http)
        if well_known not in candidates:
            candidates.append(well_known)

    metadata = _fetch_first_metadata(
        candidates, opener=eff_opener, timeout=timeout, failure_msg="Protected resource metadata discovery failed."
    )

    meta_resource = metadata.get("resource")
    if not isinstance(meta_resource, str) or canonical_resource_uri(meta_resource) != canonical_res:
        raise OAuthError("Protected resource metadata 'resource' mismatch (RFC 9728 mix-up protection failed closed).")

    raw_servers = metadata.get("authorization_servers")
    if not isinstance(raw_servers, list) or not raw_servers:
        raise OAuthError("Protected resource metadata missing non-empty 'authorization_servers'.")

    selected_as: str | None = None
    for entry in raw_servers:
        if not isinstance(entry, str) or not entry.strip():
            continue
        try:
            norm_entry = validate_outbound_url(
                entry, allowed_domains=allowed_domains, allow_loopback_http=allow_loopback_http
            ).rstrip("/")
        except ValueError:
            continue
        if norm_entry in pinned_set:
            selected_as = norm_entry
            break
    if selected_as is None:
        raise OAuthError(
            "No authorization server in protected resource metadata is allowlisted by policy (fail-closed)."
        )

    scopes_raw = metadata.get("scopes_supported")
    scopes: list[str] = []
    if isinstance(scopes_raw, list):
        scopes = [s.strip() for s in scopes_raw if isinstance(s, str) and s.strip()]
    return selected_as, tuple(scopes)


def _as_well_known_candidates(issuer_url: str) -> tuple[str, ...]:
    parsed = urllib.parse.urlparse(canonical_resource_uri(issuer_url))
    path = parsed.path.rstrip("/")
    origin = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))
    if not path:
        return (
            f"{origin}/.well-known/oauth-authorization-server",
            f"{origin}/.well-known/openid-configuration",
        )
    return (
        f"{origin}/.well-known/oauth-authorization-server{path}",
        f"{origin}/.well-known/openid-configuration{path}",
        f"{origin}{path}/.well-known/openid-configuration",
    )


def discover_authorization_server(
    issuer_url: str,
    *,
    allowed_domains: frozenset[str] | None = None,
    timeout: float = DEFAULT_OAUTH_TIMEOUT_SECONDS,
    opener: urllib.request.OpenerDirector | None = None,
    allow_loopback_http: bool = False,
    require_same_origin_endpoints: bool = True,
) -> dict[str, Any]:
    """
    Fetch and validate RFC 8414 / OIDC authorization server metadata fail-closed.

    Verifies `metadata["issuer"]` exact match (RFC 8414 Section 3.3) and validates advertised endpoints.
    """
    norm_issuer = validate_outbound_url(
        issuer_url, allowed_domains=allowed_domains, allow_loopback_http=allow_loopback_http
    ).rstrip("/")
    eff_opener = opener or build_safe_opener(
        bypass_ambient_proxy=allow_loopback_http,
        allow_loopback_http=allow_loopback_http,
    )
    candidates = _as_well_known_candidates(norm_issuer)

    metadata = _fetch_first_metadata(
        candidates, opener=eff_opener, timeout=timeout, failure_msg="Authorization server metadata discovery failed."
    )

    meta_issuer = metadata.get("issuer")
    if not isinstance(meta_issuer, str) or canonical_resource_uri(meta_issuer).rstrip("/") != norm_issuer:
        raise OAuthError("Authorization server metadata 'issuer' mismatch (RFC 8414 validation failed).")

    token_ep = metadata.get("token_endpoint")
    if not isinstance(token_ep, str):
        raise OAuthError("Authorization server metadata missing string 'token_endpoint'.")
    issuer_origin = _origin_tuple(norm_issuer)
    out = dict(metadata)
    out["token_endpoint"] = _validate_as_endpoint(
        token_ep,
        field_name="token_endpoint",
        issuer_origin=issuer_origin,
        allowed_domains=allowed_domains,
        allow_loopback_http=allow_loopback_http,
        require_same_origin=require_same_origin_endpoints,
    )
    auth_ep = metadata.get("authorization_endpoint")
    if auth_ep is not None:
        out["authorization_endpoint"] = _validate_as_endpoint(
            auth_ep,
            field_name="authorization_endpoint",
            issuer_origin=issuer_origin,
            allowed_domains=allowed_domains,
            allow_loopback_http=allow_loopback_http,
            require_same_origin=require_same_origin_endpoints,
        )
    return out


def _post_token_form(
    token_endpoint: str,
    form: Mapping[str, str],
    *,
    allowed_domains: frozenset[str] | None,
    timeout: float,
    opener: urllib.request.OpenerDirector,
    allow_loopback_http: bool,
) -> OAuthToken:
    endpoint = validate_outbound_url(
        token_endpoint, allowed_domains=allowed_domains, allow_loopback_http=allow_loopback_http
    )
    body = urllib.parse.urlencode(dict(form)).encode("utf-8")
    req = urllib.request.Request(  # noqa: S310 - endpoint validated by validate_outbound_url
        endpoint,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
    )
    deadline = time.monotonic() + timeout
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = read_bounded_bytes(resp, max_bytes=MAX_OAUTH_RESPONSE_BYTES, deadline=deadline)
    except OAuthError:
        raise
    except urllib.error.HTTPError as exc:
        raise OAuthError(f"Token endpoint returned HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        raise OAuthError(f"Token request failed: {exc}") from exc

    try:
        parsed = strict_json_loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, StrictJsonError) as exc:
        raise OAuthError(f"Malformed JSON from token endpoint: {exc}") from exc
    if not isinstance(parsed, dict):
        raise OAuthError("Token endpoint response must be a JSON object.")

    err_code = parsed.get("error")
    if isinstance(err_code, str) and err_code:
        raise OAuthError(f"Token endpoint returned OAuth error '{err_code}'.")

    access_token = parsed.get("access_token")
    token_type = parsed.get("token_type", "Bearer")
    if not isinstance(access_token, str) or not access_token or _CONTROL_CHARS_RE.search(access_token):
        raise OAuthError("Token endpoint did not return a valid 'access_token'.")
    if not isinstance(token_type, str) or token_type.strip().lower() != "bearer":
        raise OAuthError(f"Unsupported OAuth token_type {token_type!r}; expected Bearer.")

    expires_at: float | None = None
    expires_in = parsed.get("expires_in")
    if expires_in is not None:
        if (
            isinstance(expires_in, bool)
            or not isinstance(expires_in, int | float)
            or not math.isfinite(float(expires_in))
            or expires_in <= 0
        ):
            raise OAuthError("Token endpoint returned invalid 'expires_in'.")
        expires_at = time.time() + float(expires_in)

    refresh_token = parsed.get("refresh_token")
    if refresh_token is not None and (not isinstance(refresh_token, str) or not refresh_token):
        refresh_token = None
    scope = parsed.get("scope")
    if scope is not None and not isinstance(scope, str):
        scope = None

    return OAuthToken(
        access_token=access_token,
        token_type="Bearer",  # noqa: S106 - OAuth RFC 6750 scheme name
        expires_at=expires_at,
        refresh_token=refresh_token,
        scope=scope,
    )


def fetch_client_credentials_token(
    token_endpoint: str,
    *,
    client_id: str,
    client_secret: str,
    resource: str | None = None,
    scopes: Sequence[str] = (),
    allowed_domains: frozenset[str] | None = None,
    timeout: float = DEFAULT_OAUTH_TIMEOUT_SECONDS,
    opener: urllib.request.OpenerDirector | None = None,
    allow_loopback_http: bool = False,
) -> OAuthToken:
    """Acquire an OAuth 2.1 token using the `client_credentials` grant with optional RFC 8707 `resource`."""
    form: dict[str, str] = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    }
    if scopes:
        form["scope"] = " ".join(scopes)
    if resource:
        form["resource"] = canonical_resource_uri(resource)
    eff_opener = opener or build_safe_opener(
        bypass_ambient_proxy=allow_loopback_http,
        allow_loopback_http=allow_loopback_http,
    )
    return _post_token_form(
        token_endpoint,
        form,
        allowed_domains=allowed_domains,
        timeout=timeout,
        opener=eff_opener,
        allow_loopback_http=allow_loopback_http,
    )


def exchange_authorization_code(
    token_endpoint: str,
    *,
    client_id: str,
    code: str,
    redirect_uri: str,
    code_verifier: str,
    client_secret: str | None = None,
    resource: str | None = None,
    allowed_domains: frozenset[str] | None = None,
    timeout: float = DEFAULT_OAUTH_TIMEOUT_SECONDS,
    opener: urllib.request.OpenerDirector | None = None,
    allow_loopback_http: bool = False,
) -> OAuthToken:
    """Exchange a PKCE `authorization_code` for an OAuth 2.1 access token (RFC 7636 + RFC 8707)."""
    form: dict[str, str] = {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    }
    if client_secret:
        form["client_secret"] = client_secret
    if resource:
        form["resource"] = canonical_resource_uri(resource)
    eff_opener = opener or build_safe_opener(
        bypass_ambient_proxy=allow_loopback_http,
        allow_loopback_http=allow_loopback_http,
    )
    return _post_token_form(
        token_endpoint,
        form,
        allowed_domains=allowed_domains,
        timeout=timeout,
        opener=eff_opener,
        allow_loopback_http=allow_loopback_http,
    )


def refresh_access_token(
    token_endpoint: str,
    *,
    client_id: str,
    refresh_token: str,
    client_secret: str | None = None,
    resource: str | None = None,
    scopes: Sequence[str] = (),
    allowed_domains: frozenset[str] | None = None,
    timeout: float = DEFAULT_OAUTH_TIMEOUT_SECONDS,
    opener: urllib.request.OpenerDirector | None = None,
    allow_loopback_http: bool = False,
) -> OAuthToken:
    """Refresh an expired OAuth 2.1 token fail-closed."""
    form: dict[str, str] = {
        "grant_type": "refresh_token",
        "client_id": client_id,
        "refresh_token": refresh_token,
    }
    if client_secret:
        form["client_secret"] = client_secret
    if scopes:
        form["scope"] = " ".join(scopes)
    if resource:
        form["resource"] = canonical_resource_uri(resource)
    eff_opener = opener or build_safe_opener(
        bypass_ambient_proxy=allow_loopback_http,
        allow_loopback_http=allow_loopback_http,
    )
    return _post_token_form(
        token_endpoint,
        form,
        allowed_domains=allowed_domains,
        timeout=timeout,
        opener=eff_opener,
        allow_loopback_http=allow_loopback_http,
    )


def _make_pkce_callback_handler(
    expected_state: str, result_box: dict[str, str], done_event: threading.Event
) -> type[BaseHTTPRequestHandler]:
    class _CallbackHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_GET(self) -> None:
            host_only = (self.headers.get("Host") or "").strip().lower().partition(":")[0]
            if host_only not in ("127.0.0.1", "localhost"):
                self.send_response(HTTPStatus.MISDIRECTED_REQUEST)
                self.end_headers()
                return
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/callback":
                self.send_response(HTTPStatus.NOT_FOUND)
                self.end_headers()
                return
            qs = urllib.parse.parse_qs(parsed.query)
            recv_state = qs.get("state", [""])[0]
            if not recv_state or not hmac.compare_digest(recv_state, expected_state):
                result_box["error"] = "OAuth state mismatch (possible CSRF callback)."
                self.send_response(HTTPStatus.BAD_REQUEST)
                self.end_headers()
                self.wfile.write(b"Invalid OAuth state.")
                done_event.set()
                return
            if "error" in qs:
                result_box["error"] = f"Authorization error: {qs['error'][0]}"
            elif "code" in qs and qs["code"][0]:
                result_box["code"] = qs["code"][0]
            else:
                result_box["error"] = "Authorization callback missing code parameter."
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Mellyn Security authorization complete. You may close this window.")
            done_event.set()

    return _CallbackHandler


def run_pkce_flow(
    authorization_endpoint: str,
    token_endpoint: str,
    *,
    client_id: str,
    client_secret: str | None = None,
    resource: str | None = None,
    scopes: Sequence[str] = (),
    allowed_domains: frozenset[str] | None = None,
    timeout: float = DEFAULT_PKCE_TIMEOUT_SECONDS,
    opener: urllib.request.OpenerDirector | None = None,
    authorize_callback: Callable[[str], None] | None = None,
    allow_loopback_http: bool = False,
) -> OAuthToken:
    """Run an OAuth 2.1 Authorization Code + PKCE (`S256`) flow via an ephemeral loopback callback."""
    auth_ep = validate_outbound_url(
        authorization_endpoint, allowed_domains=allowed_domains, allow_loopback_http=allow_loopback_http
    )
    verifier, challenge = generate_pkce_pair()
    expected_state = secrets.token_urlsafe(32)
    done_event = threading.Event()
    result_box: dict[str, str] = {}
    handler_cls = _make_pkce_callback_handler(expected_state, result_box, done_event)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.daemon_threads = True
    port = server.server_port
    redirect_uri = f"http://127.0.0.1:{port}/callback"
    srv_thread = threading.Thread(target=server.serve_forever, name="mellyn-oauth-pkce", daemon=True)
    srv_thread.start()

    try:
        query_params: dict[str, str] = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": expected_state,
        }
        if scopes:
            query_params["scope"] = " ".join(scopes)
        if resource:
            query_params["resource"] = canonical_resource_uri(resource)
        sep = "&" if "?" in auth_ep else "?"
        authorize_url = f"{auth_ep}{sep}{urllib.parse.urlencode(query_params)}"

        if authorize_callback is not None:
            authorize_callback(authorize_url)
        else:
            print(f"Authorize Mellyn MCP client in browser: {authorize_url}", file=sys.stderr)

        if not done_event.wait(timeout=timeout):
            raise OAuthError("Timed out waiting for OAuth PKCE authorization callback.")
    finally:
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)

    if "error" in result_box:
        raise OAuthError(result_box["error"])
    code = result_box.get("code")
    if not code:
        raise OAuthError("OAuth callback completed without an authorization code.")

    return exchange_authorization_code(
        token_endpoint,
        client_id=client_id,
        code=code,
        redirect_uri=redirect_uri,
        code_verifier=verifier,
        client_secret=client_secret,
        resource=resource,
        allowed_domains=allowed_domains,
        timeout=min(timeout, DEFAULT_OAUTH_TIMEOUT_SECONDS),
        opener=opener,
        allow_loopback_http=allow_loopback_http,
    )
