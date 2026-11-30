"""
Stdlib OAuth 2.1 client configuration, thread-safe token provider, and backwards-compatible facade.

Delegates transport/SSRF/pinning primitives to `mellyn.safe_http` and RFC 9728/8414/7636/8707
discovery/grant flows to `mellyn.oauth_flows`.
"""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import ssl
import stat
import sys
import threading
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from mellyn.core.audit_storage import is_link_or_junction
from mellyn.core.strict_input import StrictJsonError, strict_json_loads
from mellyn.legacy_env import LEGACY_ENV_PREFIX
from mellyn.oauth_flows import (
    DEFAULT_OAUTH_TIMEOUT_SECONDS as DEFAULT_OAUTH_TIMEOUT_SECONDS,
)
from mellyn.oauth_flows import (
    DEFAULT_PKCE_TIMEOUT_SECONDS as DEFAULT_PKCE_TIMEOUT_SECONDS,
)
from mellyn.oauth_flows import (
    MAX_OAUTH_RESPONSE_BYTES as MAX_OAUTH_RESPONSE_BYTES,
)
from mellyn.oauth_flows import (
    OAuthToken as OAuthToken,
)
from mellyn.oauth_flows import (
    discover_authorization_server as discover_authorization_server,
)
from mellyn.oauth_flows import (
    discover_protected_resource as discover_protected_resource,
)
from mellyn.oauth_flows import (
    exchange_authorization_code as exchange_authorization_code,
)
from mellyn.oauth_flows import (
    fetch_client_credentials_token as fetch_client_credentials_token,
)
from mellyn.oauth_flows import (
    generate_pkce_pair as generate_pkce_pair,
)
from mellyn.oauth_flows import (
    parse_www_authenticate_bearer as parse_www_authenticate_bearer,
)
from mellyn.oauth_flows import (
    refresh_access_token as refresh_access_token,
)
from mellyn.oauth_flows import (
    run_pkce_flow as run_pkce_flow,
)
from mellyn.safe_http import (
    _CONTROL_CHARS_RE as _CONTROL_CHARS_RE,
)
from mellyn.safe_http import (
    _LOOPBACK_HOSTS as _LOOPBACK_HOSTS,
)
from mellyn.safe_http import (
    OAuthError as OAuthError,
)
from mellyn.safe_http import (
    _apply_stream_deadline as _apply_stream_deadline,
)
from mellyn.safe_http import (
    _connect_pinned_socket as _connect_pinned_socket,
)
from mellyn.safe_http import (
    _LoopbackPinnedHTTPConnection as _LoopbackPinnedHTTPConnection,
)
from mellyn.safe_http import (
    _LoopbackPinnedHTTPSConnection as _LoopbackPinnedHTTPSConnection,
)
from mellyn.safe_http import (
    _NoRedirectHandler as _NoRedirectHandler,
)
from mellyn.safe_http import (
    _normalize_connect_host as _normalize_connect_host,
)
from mellyn.safe_http import (
    _PinnedHTTPConnection as _PinnedHTTPConnection,
)
from mellyn.safe_http import (
    _PinnedHTTPHandler as _PinnedHTTPHandler,
)
from mellyn.safe_http import (
    _PinnedHTTPSConnection as _PinnedHTTPSConnection,
)
from mellyn.safe_http import (
    _PinnedHTTPSHandler as _PinnedHTTPSHandler,
)
from mellyn.safe_http import (
    _resolve_pinned_addresses as _resolve_pinned_addresses,
)
from mellyn.safe_http import (
    build_safe_opener as build_safe_opener,
)
from mellyn.safe_http import (
    canonical_resource_uri as canonical_resource_uri,
)
from mellyn.safe_http import (
    extract_url_host as extract_url_host,
)
from mellyn.safe_http import (
    read_bounded_bytes as read_bounded_bytes,
)
from mellyn.safe_http import (
    validate_outbound_url as validate_outbound_url,
)

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SENSITIVE_ENV_PREFIXES: tuple[str, ...] = ("MELLYN_", LEGACY_ENV_PREFIX)


def _validate_env_var_name(raw_name: str, field_label: str) -> str:
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise ValueError(f"{field_label} must be a non-empty environment variable name.")
    clean = raw_name.strip()
    if not _ENV_KEY_RE.fullmatch(clean):
        raise ValueError(f"{field_label} '{clean}' is not a valid environment variable name.")
    if clean.upper().startswith(_SENSITIVE_ENV_PREFIXES):
        raise ValueError(f"Refusing reserved Mellyn variable '{clean}' for {field_label}.")
    return clean


@dataclass(frozen=True)
class OAuthClientConfig:
    """Fail-closed OAuth 2.1 client configuration for a downstream `streamable-http` MCP server."""

    flow: Literal["client_credentials", "pkce", "bearer_env"]
    allowed_authorization_servers: tuple[str, ...] = ()
    client_id: str | None = None
    client_id_env: str | None = None
    client_secret_env: str | None = None
    bearer_token_env: str | None = None
    scopes: tuple[str, ...] = ()
    resource: str | None = None
    token_endpoint: str | None = None
    authorization_endpoint: str | None = None
    token_cache_path: Path | None = None
    allow_insecure_loopback_for_tests: bool = False

    def __post_init__(self) -> None:
        if self.flow not in ("client_credentials", "pkce", "bearer_env"):
            raise ValueError(
                f"Unsupported OAuth flow {self.flow!r}; expected 'client_credentials', 'pkce', or 'bearer_env'."
            )

        allow_lb = self.allow_insecure_loopback_for_tests
        norm_as: list[str] = []
        for idx, raw_as in enumerate(self.allowed_authorization_servers):
            clean_as = validate_outbound_url(raw_as, allow_loopback_http=allow_lb).rstrip("/")
            if urllib.parse.urlparse(clean_as).query:
                raise ValueError(f"allowed_authorization_servers[{idx}] must not contain a query string.")
            norm_as.append(clean_as)
        object.__setattr__(self, "allowed_authorization_servers", tuple(norm_as))

        for field_name in ("client_id_env", "client_secret_env", "bearer_token_env"):
            raw_val = getattr(self, field_name)
            if raw_val is not None:
                object.__setattr__(self, field_name, _validate_env_var_name(raw_val, f"oauth.{field_name}"))

        if self.client_id is not None and not self.client_id.strip():
            raise ValueError("oauth.client_id must be non-empty when set.")
        if self.client_id is not None and self.client_id_env is not None:
            raise ValueError("Specify either oauth.client_id or oauth.client_id_env, not both.")

        for field_name in ("resource", "token_endpoint", "authorization_endpoint"):
            raw_val = getattr(self, field_name)
            if raw_val is not None:
                object.__setattr__(self, field_name, validate_outbound_url(raw_val, allow_loopback_http=allow_lb))

        if self.flow == "bearer_env":
            if self.bearer_token_env is None:
                raise ValueError("oauth.flow='bearer_env' requires oauth.bearer_token_env.")
        else:
            if self.client_id is None and self.client_id_env is None:
                raise ValueError(f"oauth.flow={self.flow!r} requires oauth.client_id or oauth.client_id_env.")
            if not self.allowed_authorization_servers:
                raise ValueError(f"oauth.flow={self.flow!r} requires non-empty oauth.allowed_authorization_servers.")
            if self.flow == "client_credentials" and self.client_secret_env is None:
                raise ValueError("oauth.flow='client_credentials' requires oauth.client_secret_env.")


class OAuthTokenProvider:
    """Thread-safe OAuth 2.1 credential manager for one remote Streamable HTTP MCP server."""

    def __init__(
        self,
        config: OAuthClientConfig,
        *,
        resource_url: str,
        allowed_domains: frozenset[str] | None = None,
        proxy_url: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        authorize_callback: Callable[[str], None] | None = None,
        timeout: float = DEFAULT_OAUTH_TIMEOUT_SECONDS,
        _allow_loopback_http: bool = False,
    ) -> None:
        self.config = config
        self.allow_loopback_http = _allow_loopback_http or config.allow_insecure_loopback_for_tests
        self.resource_url = validate_outbound_url(
            resource_url,
            allowed_domains=allowed_domains,
            allow_loopback_http=self.allow_loopback_http,
        )
        self.resource = canonical_resource_uri(config.resource or self.resource_url)
        self.allowed_domains = allowed_domains
        self.opener = build_safe_opener(
            proxy_url=proxy_url,
            ssl_context=ssl_context,
            bypass_ambient_proxy=self.allow_loopback_http and proxy_url is None,
            allow_loopback_http=self.allow_loopback_http,
        )
        self.authorize_callback = authorize_callback
        self.timeout = timeout
        self._lock = threading.Lock()
        self._cache_write_warned = False
        self._token: OAuthToken | None = self._load_cached_token()

    def _load_cached_token(self) -> OAuthToken | None:
        path = self.config.token_cache_path
        if path is None or not path.exists():
            return None
        if is_link_or_junction(path) or is_link_or_junction(path.parent) or not path.is_file():
            raise OAuthError(f"Refusing unsafe OAuth token cache path '{path}'.")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            raise OAuthError(f"Refusing unsafe OAuth token cache path '{path}': {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OAuthError(f"Refusing non-regular OAuth token cache '{path}'.")
            if sys.platform != "win32" and (st.st_uid != os.getuid() or (st.st_mode & 0o077) != 0):
                raise OAuthError(f"Refusing insecure permissions or ownership on OAuth token cache '{path}'.")
            if st.st_size > 65_536:
                return None
            with os.fdopen(fd, "rb") as handle:
                raw = handle.read(65_537)
                fd = -1
            if len(raw) > 65_536:
                return None
            data = strict_json_loads(raw)
        except OAuthError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, StrictJsonError):
            return None
        finally:
            if fd >= 0:
                os.close(fd)
        return self._parse_cached_token_dict(data)

    def _parse_cached_token_dict(self, data: Any) -> OAuthToken | None:
        if not isinstance(data, dict) or data.get("binding") != self._cache_binding():
            # Issued for another server, authorization server, client, flow, or scopes:
            # sending it here would hand one server's credential to another or widen scopes.
            return None
        access = data.get("access_token")
        if not isinstance(access, str) or not access or _CONTROL_CHARS_RE.search(access):
            return None
        exp = data.get("expires_at")
        if isinstance(exp, bool) or not isinstance(exp, int | float):
            expires_at = None
        else:
            exp_f = float(exp)
            if not math.isfinite(exp_f):
                return None
            expires_at = exp_f
        raw_refresh = data.get("refresh_token")
        refresh = (
            raw_refresh
            if isinstance(raw_refresh, str) and raw_refresh and not _CONTROL_CHARS_RE.search(raw_refresh)
            else None
        )
        scope = data.get("scope") if isinstance(data.get("scope"), str) else None
        return OAuthToken(access_token=access, expires_at=expires_at, refresh_token=refresh, scope=scope)

    def _cache_binding(self) -> dict[str, Any]:
        """What a cached token was issued for. A cache is only reused when all of it matches."""
        client = self.config.client_id if self.config.client_id is not None else f"env:{self.config.client_id_env}"
        return {
            "resource": self.resource,
            "authorization_servers": sorted(self.config.allowed_authorization_servers),
            "client": client,
            "flow": self.config.flow,
            "scopes": sorted(self.config.scopes),
        }

    def _save_cached_token(self, token: OAuthToken | None) -> None:
        path = self.config.token_cache_path
        if path is None:
            return
        if is_link_or_junction(path) or is_link_or_junction(path.parent):
            raise OAuthError(f"Refusing symlink or junction OAuth token cache path '{path}'.")
        if token is None:
            if path.is_file():
                try:
                    path.unlink()
                except OSError:
                    pass
            return
        tmp_path: Path | None = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(tmp_path, flags, 0o600)
            try:
                if sys.platform != "win32":
                    os.fchmod(fd, 0o600)
                payload = (
                    json.dumps(
                        {
                            "binding": self._cache_binding(),
                            "access_token": token.access_token,
                            "token_type": token.token_type,
                            "expires_at": token.expires_at,
                            "refresh_token": token.refresh_token,
                            "scope": token.scope,
                        },
                        sort_keys=True,
                    )
                    + "\n"
                ).encode("utf-8")
                view = memoryview(payload)
                while view:
                    written = os.write(fd, view)
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_path, path)
            tmp_path = None
        except OSError as exc:
            # A cache is an optimisation. Failing here (for example a path inside a read-only config mount) used to
            # fail every call after a fresh token had been fetched; the token is kept in memory instead.
            if not self._cache_write_warned:
                self._cache_write_warned = True
                print(
                    f"mellyn: could not write OAuth token cache '{path}' ({exc}); keeping the token in memory only.",
                    file=sys.stderr,
                )
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    @staticmethod
    def _resolve_env_secret(env_name: str, label: str) -> str:
        val = os.environ.get(env_name, "").strip()
        if not val:
            raise OAuthError(f"Missing OAuth {label} environment variable '{env_name}'.")
        return val

    def _resolve_client_id(self) -> str:
        if self.config.client_id is not None:
            return self.config.client_id
        return self._resolve_env_secret(self.config.client_id_env or "", "client_id")

    def _resolve_client_secret(self) -> str | None:
        if self.config.client_secret_env is None:
            return None
        return self._resolve_env_secret(self.config.client_secret_env, "client_secret")

    def _resolve_endpoints(self, www_authenticate: str | None = None) -> tuple[str | None, str, tuple[str, ...]]:
        if self.config.token_endpoint is not None:
            return self.config.authorization_endpoint, self.config.token_endpoint, self.config.scopes

        try:
            issuer, prm_scopes = discover_protected_resource(
                self.resource_url,
                allowed_authorization_servers=self.config.allowed_authorization_servers,
                www_authenticate=www_authenticate,
                allowed_domains=self.allowed_domains,
                timeout=self.timeout,
                opener=self.opener,
                allow_loopback_http=self.allow_loopback_http,
            )
        except OAuthError as exc:
            if "HTTP 404" in str(exc) and len(self.config.allowed_authorization_servers) == 1 and not www_authenticate:
                issuer = self.config.allowed_authorization_servers[0]
                prm_scopes = ()
            else:
                raise

        as_meta = discover_authorization_server(
            issuer,
            allowed_domains=self.allowed_domains,
            timeout=self.timeout,
            opener=self.opener,
            allow_loopback_http=self.allow_loopback_http,
        )
        if self.config.flow == "pkce":
            methods = as_meta.get("code_challenge_methods_supported")
            if isinstance(methods, list) and "S256" not in methods:
                raise OAuthError("Authorization server does not advertise PKCE S256 support.")
        eff_scopes = self.config.scopes if self.config.scopes else prm_scopes
        return as_meta.get("authorization_endpoint"), str(as_meta["token_endpoint"]), eff_scopes

    def _acquire_locked(self, *, www_authenticate: str | None = None, force_refresh: bool = False) -> OAuthToken:
        if self.config.flow == "bearer_env":
            env_name = self.config.bearer_token_env or ""
            raw = os.environ.get(env_name, "").strip()
            if not raw or _CONTROL_CHARS_RE.search(raw):
                raise OAuthError(f"Missing or invalid OAuth bearer token in environment variable '{env_name}'.")
            token = OAuthToken(access_token=raw)
            self._token = token
            return token

        if not force_refresh and self._token is not None and not self._token.is_expired():
            return self._token

        auth_ep, token_ep, scopes = self._resolve_endpoints(www_authenticate=www_authenticate)
        client_id = self._resolve_client_id()
        client_secret = self._resolve_client_secret()

        if self._token is not None and self._token.refresh_token:
            try:
                refreshed = refresh_access_token(
                    token_ep,
                    client_id=client_id,
                    refresh_token=self._token.refresh_token,
                    client_secret=client_secret,
                    resource=self.resource,
                    scopes=scopes,
                    allowed_domains=self.allowed_domains,
                    timeout=self.timeout,
                    opener=self.opener,
                    allow_loopback_http=self.allow_loopback_http,
                )
                self._token = refreshed
                self._save_cached_token(refreshed)
                return refreshed
            except OAuthError:
                self._token = None

        if self.config.flow == "client_credentials":
            secret_val = client_secret or ""
            if not secret_val:
                raise OAuthError("Missing client_secret for client_credentials grant.")
            acquired = fetch_client_credentials_token(
                token_ep,
                client_id=client_id,
                client_secret=secret_val,
                resource=self.resource,
                scopes=scopes,
                allowed_domains=self.allowed_domains,
                timeout=self.timeout,
                opener=self.opener,
                allow_loopback_http=self.allow_loopback_http,
            )
        else:
            if not auth_ep:
                raise OAuthError("Authorization server metadata missing 'authorization_endpoint' for PKCE flow.")
            acquired = run_pkce_flow(
                auth_ep,
                token_ep,
                client_id=client_id,
                client_secret=client_secret,
                resource=self.resource,
                scopes=scopes,
                allowed_domains=self.allowed_domains,
                opener=self.opener,
                authorize_callback=self.authorize_callback,
                allow_loopback_http=self.allow_loopback_http,
            )

        self._token = acquired
        self._save_cached_token(acquired)
        return acquired

    def get_authorization_header(self) -> str:
        """Return `"Bearer <token>"`, acquiring or refreshing when needed."""
        with self._lock:
            token = self._acquire_locked()
            return f"Bearer {token.access_token}"

    def handle_unauthorized(self, www_authenticate: str | None = None) -> str:
        """Acquire a fresh token after HTTP 401 (running RFC 9728 discovery on the challenge)."""
        with self._lock:
            token = self._acquire_locked(www_authenticate=www_authenticate, force_refresh=True)
            return f"Bearer {token.access_token}"

    def clear_tokens(self) -> None:
        """Wipe in-memory and cached tokens immediately (AAD containment)."""
        with self._lock:
            self._token = None
            try:
                self._save_cached_token(None)
            except OAuthError:
                pass

    def forget_in_memory(self) -> None:
        """Drop the in-memory token on a clean close, keeping the cache so the next start need not sign in again."""
        with self._lock:
            self._token = None


__all__ = [
    "DEFAULT_OAUTH_TIMEOUT_SECONDS",
    "DEFAULT_PKCE_TIMEOUT_SECONDS",
    "MAX_OAUTH_RESPONSE_BYTES",
    "OAuthClientConfig",
    "OAuthError",
    "OAuthToken",
    "OAuthTokenProvider",
    "build_safe_opener",
    "canonical_resource_uri",
    "discover_authorization_server",
    "discover_protected_resource",
    "exchange_authorization_code",
    "extract_url_host",
    "fetch_client_credentials_token",
    "generate_pkce_pair",
    "parse_www_authenticate_bearer",
    "read_bounded_bytes",
    "refresh_access_token",
    "run_pkce_flow",
    "validate_outbound_url",
]
