"""
Opt-in loopback-only Approvals API adapter for `mellyn ui`.

Security properties:
- Disabled by default (`mellyn ui` stays 100% read-only unless both `--approval-url` and an
  approver key source are explicitly configured).
- Restricts upstream approval endpoints to loopback `http://` URLs with proxies disabled and all
  HTTP redirects refused so `X-Mellyn-API-Key` never leaves loopback or leaks to browsers.
- Requires a **read-the-call confirmation**: the operator types part of what the call does (the host
  or value of its first sensitive target, else its tool name), and the browser echoes the full
  `arguments_sha256` it displayed. Both are checked server-side against the live upstream pending
  call before the approval is forwarded. This is deliberate friction against click-through approval
  fatigue, not an authentication factor: the challenge is derivable from the displayed call, so a
  party holding the UI session cookie and CSRF token could compute it.
- Stamps every decision server-side as `ui:<--approver-actor>`; the browser cannot choose the
  `approved_by` / `rejected_by` identity recorded in the audit ledger.
- Enforces a **sliding 60-second approval rate cap** (`429` fail-closed when exhausted) while
  allowing rejections cleanly even when throttled.
- Scoped leases require an explicit server-derived `lease_option_id` (`lso_*`) from the held
  item, reject raw globs from the browser, fail closed at `EXTERNAL` taint, and enforce strict
  upper bounds (`ttl_seconds <= 3600`, `max_uses <= 25`).

Stdlib-importable, zero explicit `Any`, zero `typing.cast`, absolute imports only.
"""

from __future__ import annotations

import hmac
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable, Sequence
from http import HTTPStatus
from http.client import HTTPMessage, HTTPResponse
from pathlib import Path
from typing import IO, NoReturn
from urllib.parse import urlparse

from mellyn.core.audit_storage import is_link_or_junction
from mellyn.core.display import escape_invisible
from mellyn.core.normalize import JsonObject, JsonValue, as_json_object
from mellyn.core.strict_input import StrictJsonError, strict_json_loads

API_KEY_HEADER = "X-Mellyn-API-Key"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_UI_APPROVER_ACTOR = "mellyn-ui"

MAX_CONFIRM_TEXT_CHARS = 256
MAX_CONFIRM_CHALLENGE_CHARS = 64
UI_ACTOR_PREFIX = "ui:"
_TRUNCATED_MARKER = "...[truncated]"
DEFAULT_MAX_APPROVALS_PER_MINUTE = 10
MAX_APPROVALS_PER_MINUTE_CAP = 60
RATE_LIMIT_WINDOW_SECONDS = 60.0

ONE_SHOT_DEFAULT_TTL_SECONDS = 900
ONE_SHOT_MAX_TTL_SECONDS = 900
LEASE_DEFAULT_TTL_SECONDS = 600
LEASE_MAX_TTL_SECONDS = 3600
LEASE_DEFAULT_MAX_USES = 10
LEASE_MAX_USES = 25

MAX_UPSTREAM_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_ACTOR_CHARS = 128
MAX_GOAL_CHARS = 512

_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_APPROVAL_ACTION_PATH_RE = re.compile(r"^/api/v1/approvals/(apr_[A-Za-z0-9_-]{8,64})/(approve|reject)$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_APPROVE_ALLOWED_KEYS = frozenset(
    {
        "arguments_sha256",
        "confirm_text",
        "lease_option_id",
        "ttl_seconds",
        "max_uses",
    }
)
_REJECT_ALLOWED_KEYS: frozenset[str] = frozenset()


class ApprovalsUiConfigError(ValueError):
    """Raised when `mellyn ui` approval-tab configuration is invalid or insecure."""


class _ApprovalRedirectError(urllib.error.URLError):
    """Raised when an upstream approval endpoint returns a 3xx redirect (never followed)."""

    def __init__(self, code: int) -> None:
        super().__init__(f"Refusing HTTP {code} redirect from approval endpoint.")
        self.code = code


class _UpstreamStatusError(Exception):
    """Raised when the upstream approval server returns an HTTP error status."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses every HTTP redirect so `X-Mellyn-API-Key` is never forwarded across origins."""

    def http_error_301(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
    ) -> NoReturn:
        del req, msg, headers
        fp.close()
        raise _ApprovalRedirectError(code)

    http_error_302 = http_error_303 = http_error_307 = http_error_308 = http_error_301

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> None:
        del req, fp, msg, headers, newurl
        raise _ApprovalRedirectError(code)


def _build_no_redirect_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


def _has_control_or_nul(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def validate_loopback_approval_url(url: str) -> str:
    """Validate that an upstream approval URL is plain loopback `http://` with no userinfo/path/query."""
    if not isinstance(url, str) or not url.strip():
        raise ApprovalsUiConfigError("The approval URL must be http://127.0.0.1:<port> (loopback only).")
    try:
        parsed = urlparse(url.strip())
        port = parsed.port
    except ValueError as exc:
        raise ApprovalsUiConfigError("The approval URL must be http://127.0.0.1:<port> (loopback only).") from exc
    has_userinfo = parsed.username is not None or parsed.password is not None or "@" in parsed.netloc
    if parsed.scheme != "http" or parsed.hostname not in LOOPBACK_HOSTS or has_userinfo:
        raise ApprovalsUiConfigError("The approval URL must be http://127.0.0.1:<port> (loopback only).")
    hostport = parsed.netloc.rpartition("]")[2] if "]" in parsed.netloc else parsed.netloc
    if ":" in hostport and (port is None or port <= 0):
        raise ApprovalsUiConfigError("The approval URL specifies an invalid port.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ApprovalsUiConfigError("The approval URL must not include a path, query, or fragment.")
    return f"http://{parsed.netloc}"


def load_approver_key_from_options(
    *,
    key_file: Path | None = None,
    key_env: str | None = None,
) -> str:
    """Load an approver key fail-closed from either a non-symlink file or an explicit env var."""
    if key_file is not None and key_env is not None:
        raise ApprovalsUiConfigError("Specify either --approver-key-file or --approver-key-env, not both.")
    if key_file is None and key_env is None:
        raise ApprovalsUiConfigError("An approver key is required (--approver-key-file or --approver-key-env).")

    if key_file is not None:
        if is_link_or_junction(key_file) or is_link_or_junction(key_file.parent):
            raise ApprovalsUiConfigError(f"Refusing symlink or junction approver key path '{key_file}'.")
        if not key_file.exists() or not key_file.is_file():
            raise ApprovalsUiConfigError(f"Approver key file '{key_file}' does not exist or is not a regular file.")
        try:
            raw_key = key_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ApprovalsUiConfigError(f"Failed to read approver key file '{key_file}': {exc}") from exc
        clean_key = raw_key.rstrip("\r\n")
        if not clean_key or _has_control_or_nul(clean_key):
            raise ApprovalsUiConfigError("Approver key file is empty or contains invalid control characters.")
        return clean_key

    if key_env is None:
        raise ApprovalsUiConfigError("An approver key is required (--approver-key-file or --approver-key-env).")
    if not _ENV_VAR_NAME_RE.fullmatch(key_env):
        raise ApprovalsUiConfigError(f"Invalid --approver-key-env variable name '{key_env}'.")
    env_val = os.environ.get(key_env)
    if env_val is None or not env_val.strip() or _has_control_or_nul(env_val):
        raise ApprovalsUiConfigError(f"Environment variable '{key_env}' is unset or invalid for approver auth.")
    return env_val.strip()


def _validate_actor(actor: object, *, field: str) -> str:
    if not isinstance(actor, str):
        raise ValueError(f"Field '{field}' must be a non-empty string.")
    clean = actor.strip()
    if not clean or len(clean) > MAX_ACTOR_CHARS or _has_control_or_nul(clean):
        raise ValueError(f"Field '{field}' must be 1..{MAX_ACTOR_CHARS} clean characters without control chars.")
    return clean


def _validate_optional_goal(goal: str | None) -> str | None:
    if goal is None:
        return None
    if not isinstance(goal, str):
        raise ApprovalsUiConfigError("Goal must be a string.")
    if _has_control_or_nul(goal):
        raise ApprovalsUiConfigError("Goal must not contain control characters.")
    clean = goal.strip()
    if not clean:
        return None
    if len(clean) > MAX_GOAL_CHARS:
        raise ApprovalsUiConfigError(f"Goal must be at most {MAX_GOAL_CHARS} characters.")
    return clean


def confirm_challenge(item: JsonObject) -> tuple[str, str]:
    """
    Return `(hint, expected)` for the text an operator must type to approve `item` from the browser.

    The expected text comes from what the call does, so typing it means reading the call: the host of the first
    URL-valued sensitive target, else that target's value (capped), else the tool name.
    """
    raw_targets = item.get("sensitive_targets")
    if isinstance(raw_targets, list):
        for entry in raw_targets:
            if not isinstance(entry, str) or "=" not in entry:
                continue
            value = entry.split("=", 1)[1].strip()
            if value.endswith(_TRUNCATED_MARKER):
                value = value[: -len(_TRUNCATED_MARKER)].strip()
            if not value:
                continue
            if value.lower().startswith(("http://", "https://")):
                try:
                    host = urlparse(value).hostname
                except ValueError:
                    host = None
                if host:
                    return "the host of the first sensitive target", host
            return "the first sensitive target's value (after '=')", value[:MAX_CONFIRM_CHALLENGE_CHARS]
    tool = item.get("tool_name")
    return "the tool name", tool.strip() if isinstance(tool, str) else ""


def _find_unseen_targets(user_goal: str, sensitive_targets: Sequence[str]) -> list[str]:
    """Return `key=val` entries whose value does not appear in `user_goal` (case-insensitive)."""
    goal_fold = user_goal.casefold()
    unseen: list[str] = []
    for entry in sensitive_targets:
        _, _, val = entry.partition("=")
        check = val or entry
        if check and check.casefold() not in goal_fold:
            unseen.append(entry)
    return unseen


def _confirm_matches(typed: str, expected: str) -> bool:
    if not expected:
        return False
    # The page shows invisible characters escaped, so accept the text as shown as well as the raw text.
    shown_typed, shown_expected = (escape_invisible(text.strip()).casefold() for text in (typed, expected))
    return hmac.compare_digest(shown_typed.encode("utf-8"), shown_expected.encode("utf-8"))


def _validate_strict_int(value: object, *, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum or value > maximum:
        raise ValueError(f"Field '{field}' must be an integer between {minimum} and {maximum}.")
    return value


class ApprovalsApiService:
    """Authenticated browser-facing adapter over Mellyn's loopback approval HTTP server."""

    def __init__(
        self,
        *,
        approval_url: str,
        approver_key: str,
        default_actor: str = DEFAULT_UI_APPROVER_ACTOR,
        default_goal: str | None = None,
        max_approvals_per_minute: int = DEFAULT_MAX_APPROVALS_PER_MINUTE,
        upstream_timeout_seconds: float = 10.0,
        clock: Callable[[], float] = time.monotonic,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self._base_url = validate_loopback_approval_url(approval_url)
        if not isinstance(approver_key, str) or not approver_key or _has_control_or_nul(approver_key):
            raise ApprovalsUiConfigError("Approver key must be a non-empty string without control characters.")
        self._approver_key = approver_key
        self._actor = _validate_actor(
            f"{UI_ACTOR_PREFIX}{_validate_actor(default_actor, field='approver_actor')}", field="approver_actor"
        )
        self._default_goal = _validate_optional_goal(default_goal)
        self._max_approvals_per_minute = _validate_strict_int(
            max_approvals_per_minute,
            field="max_approvals_per_minute",
            minimum=1,
            maximum=MAX_APPROVALS_PER_MINUTE_CAP,
        )
        if (
            isinstance(upstream_timeout_seconds, bool)
            or not isinstance(upstream_timeout_seconds, int | float)
            or not math.isfinite(float(upstream_timeout_seconds))
            or float(upstream_timeout_seconds) <= 0.0
        ):
            raise ApprovalsUiConfigError("upstream_timeout_seconds must be finite and positive.")
        self._upstream_timeout_seconds = float(upstream_timeout_seconds)
        self._clock = clock
        self._opener = opener or _build_no_redirect_opener()
        self._lock = threading.Lock()
        self._next_reservation_id = 0
        self._reservations: deque[tuple[int, float]] = deque()

    def _prune_rate_window_locked(self, now: float) -> None:
        while self._reservations and (now - self._reservations[0][1]) >= RATE_LIMIT_WINDOW_SECONDS:
            self._reservations.popleft()

    def _remaining_approvals_locked(self, now: float) -> tuple[int, int]:
        self._prune_rate_window_locked(now)
        used = len(self._reservations)
        remaining = max(0, self._max_approvals_per_minute - used)
        if remaining > 0 or not self._reservations:
            return remaining, 0
        oldest_ts = self._reservations[0][1]
        retry_after = max(1, math.ceil(RATE_LIMIT_WINDOW_SECONDS - (now - oldest_ts)))
        return 0, retry_after

    def _reserve_approval_slot(self) -> tuple[int | None, int, int]:
        """Atomically check and reserve one per-minute approval slot; returns `(token_id, remaining, retry_after)`."""
        with self._lock:
            now = self._clock()
            remaining, retry_after = self._remaining_approvals_locked(now)
            if remaining <= 0:
                return None, 0, retry_after
            self._next_reservation_id += 1
            res_id = self._next_reservation_id
            self._reservations.append((res_id, now))
            return res_id, max(0, remaining - 1), 0

    def _release_approval_slot(self, res_id: int) -> None:
        with self._lock:
            self._reservations = deque(item for item in self._reservations if item[0] != res_id)

    def _read_bounded_upstream(self, stream: HTTPResponse) -> JsonObject:
        raw = stream.read(MAX_UPSTREAM_RESPONSE_BYTES + 1)
        if len(raw) > MAX_UPSTREAM_RESPONSE_BYTES:
            raise _UpstreamStatusError(int(HTTPStatus.BAD_GATEWAY), "Upstream approval response exceeded size cap.")
        try:
            parsed = strict_json_loads(raw)
        except (UnicodeDecodeError, StrictJsonError, ValueError, TypeError) as exc:
            raise _UpstreamStatusError(
                int(HTTPStatus.BAD_GATEWAY), "Upstream approval server returned invalid JSON."
            ) from exc
        if not isinstance(parsed, dict):
            raise _UpstreamStatusError(
                int(HTTPStatus.BAD_GATEWAY),
                "Upstream approval server returned a non-object JSON payload.",
            )
        return as_json_object(parsed)

    def _upstream_call(self, method: str, path: str, body: JsonObject | None = None) -> JsonObject:
        data = None if body is None else json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(  # noqa: S310 - base URL is validated loopback http://
            self._base_url + path,
            data=data,
            method=method,
            headers={API_KEY_HEADER: self._approver_key, "Content-Type": "application/json"},
        )
        try:
            with self._opener.open(request, timeout=self._upstream_timeout_seconds) as response:
                if 300 <= response.status < 400:
                    raise _ApprovalRedirectError(int(response.status))
                return self._read_bounded_upstream(response)
        except _ApprovalRedirectError:
            raise _UpstreamStatusError(
                int(HTTPStatus.BAD_GATEWAY),
                "Upstream approval server attempted an HTTP redirect; refusing to follow.",
            ) from None
        except urllib.error.HTTPError as exc:
            with exc:
                status = int(exc.code)
                if 300 <= status < 400:
                    raise _UpstreamStatusError(
                        int(HTTPStatus.BAD_GATEWAY),
                        "Upstream approval server attempted an HTTP redirect; refusing to follow.",
                    ) from None
                raw_err = exc.read(MAX_UPSTREAM_RESPONSE_BYTES + 1)
            detail = exc.reason or "Upstream approval server refused the request."
            if len(raw_err) <= MAX_UPSTREAM_RESPONSE_BYTES and raw_err:
                try:
                    parsed_err = strict_json_loads(raw_err)
                except (UnicodeDecodeError, StrictJsonError, ValueError, TypeError):
                    parsed_err = None
                if isinstance(parsed_err, dict) and isinstance(parsed_err.get("error"), str):
                    detail = str(parsed_err["error"])
            if status == int(HTTPStatus.FORBIDDEN):
                raise _UpstreamStatusError(
                    int(HTTPStatus.BAD_GATEWAY),
                    "Upstream approval server rejected the configured approver key.",
                ) from None
            if status in (
                int(HTTPStatus.BAD_REQUEST),
                int(HTTPStatus.NOT_FOUND),
                int(HTTPStatus.CONFLICT),
                int(HTTPStatus.INTERNAL_SERVER_ERROR),
            ):
                raise _UpstreamStatusError(status, detail) from None
            raise _UpstreamStatusError(
                int(HTTPStatus.BAD_GATEWAY),
                f"Upstream approval server returned unexpected status {status}.",
            ) from None
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise _UpstreamStatusError(
                int(HTTPStatus.BAD_GATEWAY),
                "Upstream approval server is not reachable.",
            ) from exc

    def _fetch_pending_list(self) -> list[JsonObject]:
        payload = self._upstream_call("GET", "/v1/pending")
        raw_pending = payload.get("pending")
        if not isinstance(raw_pending, list):
            raise _UpstreamStatusError(
                int(HTTPStatus.BAD_GATEWAY),
                "Upstream approval server returned malformed pending list.",
            )
        pending_items: list[JsonObject] = []
        for entry in raw_pending:
            if not isinstance(entry, dict):
                raise _UpstreamStatusError(
                    int(HTTPStatus.BAD_GATEWAY),
                    "Upstream approval server returned malformed pending entry.",
                )
            pending_items.append(as_json_object(entry))
        return pending_items

    def _handle_list_pending(self) -> tuple[int, JsonObject]:
        try:
            pending_items = self._fetch_pending_list()
        except _UpstreamStatusError as exc:
            return exc.status, {"error": exc.message}

        with self._lock:
            remaining, retry_after = self._remaining_approvals_locked(self._clock())

        pending_json: list[JsonValue] = []
        for entry in pending_items:
            hint, _ = confirm_challenge(entry)
            annotated = dict(entry)
            annotated["confirm_hint"] = hint
            if self._default_goal is not None:
                effective_goal = self._default_goal
                annotated["user_goal"] = self._default_goal
            else:
                raw_goal = entry.get("user_goal")
                effective_goal = raw_goal.strip() if isinstance(raw_goal, str) and raw_goal.strip() else ""
            if effective_goal:
                raw_targets = entry.get("sensitive_targets")
                str_targets = [t for t in raw_targets if isinstance(t, str)] if isinstance(raw_targets, list) else []
                unseen = _find_unseen_targets(effective_goal, str_targets)
                unseen_json: list[JsonValue] = list(unseen)
                annotated["unseen_targets"] = unseen_json
            pending_json.append(annotated)
        return int(HTTPStatus.OK), {
            "pending": pending_json,
            "policy": {
                "max_approvals_per_minute": self._max_approvals_per_minute,
                "approvals_remaining_this_minute": remaining,
                "retry_after_seconds": retry_after,
                "approver_actor": self._actor,
                "one_shot_default_ttl_seconds": ONE_SHOT_DEFAULT_TTL_SECONDS,
                "one_shot_max_ttl_seconds": ONE_SHOT_MAX_TTL_SECONDS,
                "lease_default_ttl_seconds": LEASE_DEFAULT_TTL_SECONDS,
                "lease_max_ttl_seconds": LEASE_MAX_TTL_SECONDS,
                "lease_default_max_uses": LEASE_DEFAULT_MAX_USES,
                "lease_max_uses": LEASE_MAX_USES,
            },
        }

    def _handle_approve(self, approval_id: str, body: JsonObject) -> tuple[int, JsonObject]:
        unknown = set(body.keys()) - _APPROVE_ALLOWED_KEYS
        if unknown:
            return int(HTTPStatus.BAD_REQUEST), {
                "error": f"Unexpected keys in approval payload: {', '.join(sorted(unknown))}."
            }

        displayed_sha = body.get("arguments_sha256")
        if not isinstance(displayed_sha, str) or _SHA256_HEX_RE.fullmatch(displayed_sha) is None:
            return int(HTTPStatus.BAD_REQUEST), {
                "error": "Field 'arguments_sha256' must be the 64-char lowercase hex digest of the displayed call."
            }
        typed = body.get("confirm_text")
        if (
            not isinstance(typed, str)
            or not typed.strip()
            or len(typed) > MAX_CONFIRM_TEXT_CHARS
            or _has_control_or_nul(typed)
        ):
            return int(HTTPStatus.BAD_REQUEST), {
                "error": "Field 'confirm_text' is required: type the requested part of the call shown above."
            }

        lease_option_id = body.get("lease_option_id")
        is_lease = lease_option_id is not None
        try:
            if not is_lease:
                raw_uses = body.get("max_uses", 1)
                if isinstance(raw_uses, bool) or not isinstance(raw_uses, int) or raw_uses != 1:
                    raise ValueError(
                        "Browser single-call approvals are restricted to max_uses=1; "
                        "select a server-derived scoped lease for repeated workspace writes."
                    )
                max_uses = 1
                ttl_seconds = _validate_strict_int(
                    body.get("ttl_seconds", ONE_SHOT_DEFAULT_TTL_SECONDS),
                    field="ttl_seconds",
                    minimum=1,
                    maximum=ONE_SHOT_MAX_TTL_SECONDS,
                )
            else:
                if not isinstance(lease_option_id, str) or not lease_option_id.startswith("lso_"):
                    raise ValueError("Field 'lease_option_id' must be an opaque 'lso_*' identifier.")
                max_uses = _validate_strict_int(
                    body.get("max_uses", LEASE_DEFAULT_MAX_USES),
                    field="max_uses",
                    minimum=1,
                    maximum=LEASE_MAX_USES,
                )
                ttl_seconds = _validate_strict_int(
                    body.get("ttl_seconds", LEASE_DEFAULT_TTL_SECONDS),
                    field="ttl_seconds",
                    minimum=1,
                    maximum=LEASE_MAX_TTL_SECONDS,
                )
        except ValueError as exc:
            return int(HTTPStatus.BAD_REQUEST), {"error": str(exc)}

        # Verify against the live pending call before consuming a rate-limit slot.
        try:
            pending_items = self._fetch_pending_list()
        except _UpstreamStatusError as exc:
            return exc.status, {"error": exc.message}

        target_item: JsonObject | None = None
        for entry in pending_items:
            if entry.get("approval_id") == approval_id:
                target_item = entry
                break
        if target_item is None:
            return int(HTTPStatus.NOT_FOUND), {"error": f"Unknown or expired approval_id '{approval_id}'."}

        expected_sha = target_item.get("arguments_sha256")
        if not isinstance(expected_sha, str) or _SHA256_HEX_RE.fullmatch(expected_sha) is None:
            return int(HTTPStatus.BAD_GATEWAY), {"error": "Pending call is missing a valid arguments_sha256 digest."}

        if not hmac.compare_digest(displayed_sha, expected_sha):
            return int(HTTPStatus.CONFLICT), {
                "error": "The displayed call no longer matches the pending call; refresh and review it again."
            }
        hint, expected_text = confirm_challenge(target_item)
        if not _confirm_matches(typed, expected_text):
            return int(HTTPStatus.CONFLICT), {"error": f"Confirmation text does not match {hint} of this call."}

        if is_lease:
            taint_level = str(target_item.get("taint_level") or "").strip().lower()
            if taint_level == "external":
                return int(HTTPStatus.CONFLICT), {
                    "error": "Scoped leases are forbidden when session taint is EXTERNAL; use Approve Once."
                }
            raw_offers = target_item.get("lease_options")
            offer_ids = (
                {
                    str(offer.get("lease_option_id"))
                    for offer in raw_offers
                    if isinstance(offer, dict) and isinstance(offer.get("lease_option_id"), str)
                }
                if isinstance(raw_offers, list)
                else set()
            )
            if lease_option_id not in offer_ids:
                return int(HTTPStatus.BAD_REQUEST), {
                    "error": f"Unknown or ineligible lease_option_id '{lease_option_id}' for this pending call."
                }

        res_id, _, retry_after = self._reserve_approval_slot()
        if res_id is None:
            return int(HTTPStatus.TOO_MANY_REQUESTS), {
                "error": (
                    f"Approval rate limit reached ({self._max_approvals_per_minute}/min). "
                    f"Wait {retry_after}s or use `mellyn approve watch` in your terminal."
                ),
                "retry_after_seconds": retry_after,
            }

        upstream_body: JsonObject = {
            "approved_by": self._actor,
            "arguments_sha256": expected_sha,
            "ttl_seconds": ttl_seconds,
            "max_uses": max_uses,
        }
        if is_lease and isinstance(lease_option_id, str):
            upstream_body["lease_option_id"] = lease_option_id

        try:
            resp = self._upstream_call("POST", f"/v1/pending/{approval_id}/approve", upstream_body)
        except _UpstreamStatusError as exc:
            self._release_approval_slot(res_id)
            return exc.status, {"error": exc.message}

        with self._lock:
            remaining_after, _ = self._remaining_approvals_locked(self._clock())

        out = dict(resp)
        out["approvals_remaining_this_minute"] = remaining_after
        return int(HTTPStatus.OK), out

    def _handle_reject(self, approval_id: str, body: JsonObject) -> tuple[int, JsonObject]:
        unknown = set(body.keys()) - _REJECT_ALLOWED_KEYS
        if unknown:
            return int(HTTPStatus.BAD_REQUEST), {
                "error": f"Unexpected keys in reject payload: {', '.join(sorted(unknown))}."
            }
        try:
            resp = self._upstream_call("POST", f"/v1/pending/{approval_id}/reject", {"rejected_by": self._actor})
        except _UpstreamStatusError as exc:
            return exc.status, {"error": exc.message}
        return int(HTTPStatus.OK), resp

    def handle_request(self, method: str, path: str, body: JsonObject) -> tuple[int, JsonObject] | None:
        """Dispatch opt-in `/api/v1/approvals/*` UI routes; returns `None` for unmatched routes."""
        if method == "GET" and path == "/api/v1/approvals/pending":
            return self._handle_list_pending()
        if method == "POST":
            matched = _APPROVAL_ACTION_PATH_RE.fullmatch(path)
            if matched is None:
                return None
            approval_id, action = matched.group(1), matched.group(2)
            if action == "approve":
                return self._handle_approve(approval_id, body)
            return self._handle_reject(approval_id, body)
        return None


__all__ = [
    "API_KEY_HEADER",
    "ApprovalsApiService",
    "ApprovalsUiConfigError",
    "DEFAULT_MAX_APPROVALS_PER_MINUTE",
    "DEFAULT_UI_APPROVER_ACTOR",
    "LEASE_DEFAULT_MAX_USES",
    "LEASE_DEFAULT_TTL_SECONDS",
    "LEASE_MAX_TTL_SECONDS",
    "LEASE_MAX_USES",
    "LOOPBACK_HOSTS",
    "MAX_APPROVALS_PER_MINUTE_CAP",
    "MAX_CONFIRM_TEXT_CHARS",
    "ONE_SHOT_DEFAULT_TTL_SECONDS",
    "ONE_SHOT_MAX_TTL_SECONDS",
    "UI_ACTOR_PREFIX",
    "confirm_challenge",
    "load_approver_key_from_options",
    "validate_loopback_approval_url",
]
