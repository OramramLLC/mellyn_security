"""
Human approval channel for the MCP gateway.

When the authorizer answers REQUIRE_APPROVAL, the gateway records the exact call as a pending approval and
tells the agent its ID. A human lists and approves it through a small HTTP server bound to 127.0.0.1, using
the APPROVER key (see credentials.py), for example with `python -m mellyn.approve`. Approving issues a grant
for that exact call; the agent then retries and the call goes through once (or `max_uses` times).

The agent side of the gateway never holds the approver key, so a prompt-injected agent that can reach the
port (for instance through a shell tool) still cannot approve anything.
"""

from __future__ import annotations

import builtins
import contextlib
import hmac
import json
import re
import secrets
import socket
import threading
import urllib.error
import urllib.request
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from email.message import Message
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Literal, Protocol

from mellyn.audit import AuditChainError, hash_arguments
from mellyn.authorizer import MAX_GRANT_TTL_SECONDS, MAX_GRANT_USES, Authorizer, GrantRequest
from mellyn.core.strict_input import parse_content_length, strict_json_loads
from mellyn.credentials import CredentialConfig, Role
from mellyn.egress.guards import NON_EXECUTABLE_WRITE_EXTENSIONS
from mellyn.models import (
    ApprovalGrant,
    AuthorizationResult,
    TaintLevel,
    ToolCallRequest,
    canonical_json,
    effective_mcp_method,
    utc_now,
    validate_strict_lease_globs,
)

MAX_PENDING = 100
PENDING_TTL_SECONDS = 3600
MAX_BODY_BYTES = 16 * 1024
DEFAULT_LEASE_TTL_SECONDS = 600
MAX_LEASE_TTL_SECONDS = 3600
DEFAULT_LEASE_MAX_USES = 10
MAX_LEASE_USES = 25
# Idle timeout for one socket read or write.
APPROVAL_SOCKET_TIMEOUT_SECONDS = 10.0
# Total time one connection may hold a slot, however steadily it trickles bytes. Without it, a client sending one
# header line every few seconds never hits the idle timeout and keeps its slot forever, so MAX_CONCURRENT clients
# could lock the approver out. It must exceed the relay's 10 s upstream call.
APPROVAL_REQUEST_DEADLINE_SECONDS = 30.0
MAX_CONCURRENT_APPROVAL_CONNECTIONS = 32
API_KEY_HEADER = "X-Mellyn-API-Key"
PENDING_LIST_PATH = "/v1/pending"
PENDING_BATCH_PATH = "/v1/pending/batch"
MAX_BATCH_DECISIONS = 20
MAX_TAINT_SOURCES_IN_PENDING = 10
MAX_SENSITIVE_TARGETS = 12
MAX_SENSITIVE_TARGET_CHARS = 256
MAX_SESSION_CONTEXT_ITEMS = 8
MAX_SESSION_CONTEXT_ENTRY_CHARS = 160
MAX_SESSION_CONTEXT_VALUE_CHARS = 80
MAX_TRACKED_CONTEXT_SESSIONS = 256
MAX_USER_GOAL_CHARS = 512
_APPROVAL_ID_RE = re.compile(r"^apr_[A-Za-z0-9_-]{8,64}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_PLAIN_ARG_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
CallOutcome = Literal["ok", "error", "no_reply"]
_OUTCOME_NOTES: dict[CallOutcome, str] = {
    "ok": "",
    "error": "[returned an error] ",
    "no_reply": "[no valid reply, may have run] ",
}
_APPROVE_PATH = re.compile(r"^/v1/pending/(apr_[A-Za-z0-9_-]{8,64})/(approve|reject)$")
_SINGLE_APPROVE_ALLOWED_KEYS = frozenset(
    {"approved_by", "ttl_seconds", "max_uses", "arguments_sha256", "lease_option_id"}
)
_SENSITIVE_ARG_KEYS = frozenset(
    {
        "recipient",
        "recipients",
        "to",
        "cc",
        "bcc",
        "participants",
        "email",
        "emails",
        "iban",
        "account",
        "url",
        "urls",
        "uri",
        "path",
        "file_path",
        "target",
        "channel",
        "channels",
        "user",
        "users",
        "host",
        "domain",
    }
)
# The lookbehind makes a match start only at the beginning of a run of address characters. Without it, a long
# run with no '@' is rescanned from every position, which is quadratic in the agent-supplied argument length.
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# Country code, two check digits, then an alphanumeric BBAN (GB, NL, and FR IBANs, for example, contain letters).
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")


class _ReadableBinaryStream(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


def read_bounded_http_body(
    headers: Message,
    rfile: _ReadableBinaryStream,
    *,
    max_bytes: int = MAX_BODY_BYTES,
) -> tuple[bytes | None, HTTPStatus | None, str | None]:
    """
    Validate Transfer-Encoding / Content-Length headers and read an exact bounded request body.

    Returns `(body, None, None)` on success or `(None, status, error_message)` on rejection.
    """
    if headers.get("Transfer-Encoding") is not None:
        return None, HTTPStatus.BAD_REQUEST, "Transfer-Encoding is not supported."
    cl_values = headers.get_all("Content-Length") or []
    if len(cl_values) > 1:
        return None, HTTPStatus.BAD_REQUEST, "Duplicate Content-Length header is forbidden."
    if not cl_values:
        return b"", None, None
    length = parse_content_length(cl_values[0])
    if length is None:
        return None, HTTPStatus.BAD_REQUEST, "Invalid Content-Length header."
    if length > max_bytes:
        return None, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Body missing or too large."
    if length == 0:
        return b"", None, None
    body = rfile.read(length)
    if len(body) != length:
        return None, HTTPStatus.BAD_REQUEST, "Incomplete request body."
    return body, None, None


def parse_approval_route(method: str, path: str) -> tuple[str | None, str] | None:
    """
    Parse an exact approval HTTP route shared by the approval server and loopback relay.

    Returns `(None, "list")` for `GET /v1/pending`, `(None, "batch")` for `POST /v1/pending/batch`,
    `(approval_id, "approve" | "reject")` for `POST /v1/pending/apr_.../(approve|reject)`, or `None`
    for any other method/path.
    """
    if method == "GET" and path == PENDING_LIST_PATH:
        return (None, "list")
    if method == "POST":
        if path == PENDING_BATCH_PATH:
            return (None, "batch")
        match = _APPROVE_PATH.fullmatch(path)
        if match is not None:
            approval_id, action = match.groups()
            return (approval_id, action)
    return None


def _collect_sensitive_values(key: str, value: Any, out: list[tuple[str, str]]) -> None:
    if isinstance(value, dict):
        for child_k, child_v in value.items():
            _collect_sensitive_values(str(child_k), child_v, out)
        return
    if isinstance(value, (list, tuple)):
        for elem in value:
            _collect_sensitive_values(key, elem, out)
        return
    if not isinstance(value, str):
        return
    stripped = value.strip()
    if key.lower() in _SENSITIVE_ARG_KEYS and len(stripped) >= 3:
        out.append((key, stripped))
    for pattern in (_EMAIL_RE, _IBAN_RE, _URL_RE):
        for match in pattern.findall(stripped):
            out.append((key, match))


def extract_sensitive_targets(
    arguments: dict[str, Any],
    *,
    max_items: int = MAX_SENSITIVE_TARGETS,
    scrub: Callable[[str], str] | None = None,
) -> tuple[str, ...]:
    """
    Extract deterministic target/recipient/email/IBAN/URL strings from tool-call arguments.

    `scrub` runs on each entry before it is cut to `MAX_SENSITIVE_TARGET_CHARS`, so a secret or canary that
    straddles the cut is still redacted whole.
    """
    return tuple(_all_sensitive_targets(arguments, scrub)[:max_items])


def _all_sensitive_targets(arguments: dict[str, Any], scrub: Callable[[str], str] | None) -> list[str]:
    collected: list[tuple[str, str]] = []
    _collect_sensitive_values("", arguments, collected)
    clean = scrub or (lambda text: text)
    return sorted({_bound_target(clean(f"{key}={val}")) for key, val in collected if val})


def select_sensitive_targets(
    arguments: dict[str, Any],
    *,
    user_goal: str | None = None,
    scrub: Callable[[str], str] | None = None,
) -> tuple[tuple[str, ...], int]:
    """
    Return up to `MAX_SENSITIVE_TARGETS` targets to show an approver, and how many more were left out.

    Every target is compared with `user_goal` before the cut and the unseen ones go first, so an agent cannot push
    the one that matters off the list by padding the call with targets the user did mention.
    """
    targets = _all_sensitive_targets(arguments, scrub)
    if user_goal:
        unseen = frozenset(find_unseen_targets(user_goal, targets))
        targets.sort(key=lambda entry: entry not in unseen)
    return tuple(targets[:MAX_SENSITIVE_TARGETS]), max(0, len(targets) - MAX_SENSITIVE_TARGETS)


def _bound_text(text: str, max_chars: int) -> str:
    stripped = text.strip()
    if len(stripped) <= max_chars:
        return stripped
    return stripped[: max_chars - 14] + "...[truncated]"


def _bound_target(entry: str) -> str:
    # Bounded so one held call cannot inflate the /v1/pending listing past what the relay will carry. A cut
    # value no longer matches the user goal, so `find_unseen_targets` still flags it.
    return _bound_text(entry, MAX_SENSITIVE_TARGET_CHARS)


def validate_operator_goal(goal: str | None) -> str | None:
    """Validate an operator-supplied goal string (fail-closed on non-string, control chars, or excess length)."""
    if goal is None:
        return None
    if not isinstance(goal, str):
        raise ValueError("Goal must be a string.")
    if "\x00" in goal or any(ord(ch) < 32 or ord(ch) == 127 for ch in goal):
        raise ValueError("Goal must not contain control characters.")
    clean = goal.strip()
    if not clean:
        return None
    if len(clean) > MAX_USER_GOAL_CHARS:
        raise ValueError(f"Goal must be at most {MAX_USER_GOAL_CHARS} characters.")
    return clean


def _preview_arguments(arguments: Mapping[str, Any], clean: Callable[[str], str]) -> str:
    """Render arguments as `key="value"` pairs, target-like keys first, stopping once an entry is full."""
    parts: list[str] = []
    used = 0
    for key in sorted(arguments, key=lambda k: (k.lower() not in _SENSITIVE_ARG_KEYS, k)):
        value = arguments[key]
        # Scrub before cutting, so a secret that straddles the cut is still redacted whole.
        text = clean(value if isinstance(value, str) else json.dumps(_scrub_json_value(value, clean)))
        if len(text) > MAX_SESSION_CONTEXT_VALUE_CHARS:
            text = text[: MAX_SESSION_CONTEXT_VALUE_CHARS - 3] + "..."
        name = clean(key)
        if _PLAIN_ARG_NAME_RE.fullmatch(name) is None:
            name = json.dumps(name, ensure_ascii=False)
        # Quoting keeps agent-written text inside its own value, so it cannot pass for another call or a note.
        shown = json.dumps(text, ensure_ascii=False) if isinstance(value, str) else text
        parts.append(f"{name}={shown}")
        used += len(parts[-1])
        if used > MAX_SESSION_CONTEXT_ENTRY_CHARS:
            break
    return ", ".join(parts)


def format_session_context_entry(
    mcp_server: str | None,
    tool_name: str,
    arguments: Mapping[str, Any],
    *,
    outcome: CallOutcome = "ok",
    scrub: Callable[[str], str] | None = None,
) -> str:
    """Format a bounded, redacted single-line summary of a call the gateway sent to a server."""
    label = f"{mcp_server}/{tool_name}" if mcp_server else tool_name
    raw = f"{label}({_preview_arguments(arguments, scrub or (lambda text: text))})"
    # The note goes first, where neither the length limit nor text from the agent can reach it.
    return _bound_text(_OUTCOME_NOTES[outcome] + raw, MAX_SESSION_CONTEXT_ENTRY_CHARS)


def find_unseen_targets(user_goal: str, sensitive_targets: Sequence[str]) -> tuple[str, ...]:
    """Return `key=val` entries whose value does not appear in `user_goal` (case-insensitive)."""
    goal_fold = user_goal.casefold()
    unseen: list[str] = []
    for entry in sensitive_targets:
        _, _, val = entry.partition("=")
        check = val or entry
        if check and check.casefold() not in goal_fold:
            unseen.append(entry)
    return tuple(unseen)


def _scrub_json_value(value: Any, scrub_fn: Callable[[str], str]) -> Any:
    """Recursively scrub strings in a JSON-compatible tree for safe display without mutating `value`."""
    if isinstance(value, str):
        return scrub_fn(value)
    if isinstance(value, dict):
        return {k: _scrub_json_value(v, scrub_fn) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_json_value(item, scrub_fn) for item in value]
    if isinstance(value, tuple):
        return [_scrub_json_value(item, scrub_fn) for item in value]
    return value


class ApprovalRedirectError(urllib.error.URLError):
    """Raised when an approval endpoint responds with a 3xx redirect (never followed)."""

    def __init__(self, code: int) -> None:
        super().__init__(f"Refusing HTTP {code} redirect from approval endpoint.")
        self.code = code


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses every HTTP redirect so X-Mellyn-API-Key is never forwarded across origins."""

    def http_error_301(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        if fp is not None:
            fp.close()
        raise ApprovalRedirectError(code)

    http_error_302 = http_error_303 = http_error_307 = http_error_308 = http_error_301

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise ApprovalRedirectError(code)


def build_approval_opener(*extra_handlers: urllib.request.BaseHandler) -> urllib.request.OpenerDirector:
    """Build an HTTP opener that disables environment proxies and refuses every 3xx redirect."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler(), *extra_handlers)


class BatchNotFoundError(KeyError):
    """Raised when one or more approval IDs in a batch are unknown or expired."""


class BatchConflictError(ValueError):
    """Raised when an approval item's arguments_sha256 does not match the held call."""


@dataclass(frozen=True)
class BatchDecisionItem:
    """Single item inside an atomic `POST /v1/pending/batch` request."""

    approval_id: str
    action: Literal["approve", "reject"]
    arguments_sha256: str | None = None
    ttl_seconds: int = 900
    max_uses: int = 1


@dataclass(frozen=True)
class BatchDecisionResult:
    """Per-item outcome returned by `PendingApprovals.apply_batch`."""

    approval_id: str
    action: Literal["approve", "reject"]
    grant_id: str | None = None
    max_uses: int | None = None
    expires_at: str | None = None
    rejected: bool = False


@dataclass(frozen=True)
class LeaseOffer:
    """Server-derived opaque bounded lease offered to the approver when a held call is lease-eligible."""

    lease_option_id: str
    path_globs: tuple[str, ...]
    max_taint_level: str = TaintLevel.WORKSPACE.value
    default_ttl_seconds: int = DEFAULT_LEASE_TTL_SECONDS
    max_ttl_seconds: int = MAX_LEASE_TTL_SECONDS
    default_max_uses: int = DEFAULT_LEASE_MAX_USES
    max_uses: int = MAX_LEASE_USES
    note: str = "Valid at CLEAN/WORKSPACE taint only; stops automatically if EXTERNAL content enters this session."

    def to_json(self) -> dict[str, Any]:
        return {
            "lease_option_id": self.lease_option_id,
            "path_globs": list(self.path_globs),
            "max_taint_level": self.max_taint_level,
            "default_ttl_seconds": self.default_ttl_seconds,
            "max_ttl_seconds": self.max_ttl_seconds,
            "default_max_uses": self.default_max_uses,
            "max_uses": self.max_uses,
            "note": self.note,
        }


def _derive_lease_options(
    authorizer: Authorizer,
    request: ToolCallRequest,
    result: AuthorizationResult,
) -> tuple[LeaseOffer, ...]:
    """Derive the narrowest safe non-executable workspace-directory lease for `request`, or `()`."""
    if result.taint_level == TaintLevel.EXTERNAL:
        return ()
    cap = authorizer.policy.capability_for(request.tool_name, request.mcp_server)
    if cap is None or cap.pure or cap.url_args or cap.url_read_args or cap.shell_argv_arg is not None:
        return ()
    rel_paths = authorizer.resolve_lease_paths(request)
    if not rel_paths:
        return ()

    derived: list[str] = []
    for rel in rel_paths:
        if "/" not in rel:
            return ()
        parent, filename = rel.rsplit("/", 1)
        if not parent or parent in (".", "..") or "*" in parent or "?" in parent:
            return ()
        if any(seg.startswith(".") for seg in rel.split("/")):
            return ()
        dot_idx = filename.rfind(".")
        if dot_idx < 0 or dot_idx == len(filename) - 1:
            return ()
        ext = filename[dot_idx:].lower()
        if ext not in NON_EXECUTABLE_WRITE_EXTENSIONS:
            return ()
        derived.append(f"{parent}/*{ext}")

    unique_globs = tuple(dict.fromkeys(derived))
    try:
        validated = validate_strict_lease_globs(
            unique_globs,
            allowed_extensions=NON_EXECUTABLE_WRITE_EXTENSIONS,
        )
    except ValueError:
        return ()
    return (
        LeaseOffer(
            lease_option_id=f"lso_{secrets.token_hex(6)}",
            path_globs=validated,
        ),
    )


@dataclass(frozen=True)
class PendingApproval:
    approval_id: str
    session_id: str
    mcp_server: str | None
    tool_name: str
    arguments: dict[str, Any]
    reasons: tuple[str, ...]
    audit_id: str
    created_at: datetime = field(default_factory=utc_now)
    mcp_method: str | None = None
    risk_tier: str = "medium"
    tainted: bool = False
    taint_level: str = TaintLevel.CLEAN.value
    taint_sources: tuple[str, ...] = ()
    arguments_sha256: str = ""
    sensitive_targets: tuple[str, ...] = ()
    sensitive_targets_omitted: int = 0
    lease_options: tuple[LeaseOffer, ...] = ()
    user_goal: str | None = None
    session_context: tuple[str, ...] = ()
    session_context_omitted: int = 0
    display_arguments: dict[str, Any] | None = field(default=None, repr=False, compare=False)

    def to_json(self) -> dict[str, Any]:
        shown_args = self.display_arguments if self.display_arguments is not None else dict(self.arguments)
        payload: dict[str, Any] = {
            "approval_id": self.approval_id,
            "session_id": self.session_id,
            "mcp_server": self.mcp_server,
            "tool_name": self.tool_name,
            "arguments": shown_args,
            "reasons": list(self.reasons),
            "audit_id": self.audit_id,
            "created_at": self.created_at.isoformat(),
            "expires_at": (self.created_at + timedelta(seconds=PENDING_TTL_SECONDS)).isoformat(),
            "mcp_method": self.mcp_method,
            "risk_tier": self.risk_tier,
            "tainted": self.tainted,
            "taint_level": self.taint_level,
            "taint_sources": list(self.taint_sources),
            "arguments_sha256": self.arguments_sha256 or hash_arguments(self.arguments),
            "sensitive_targets": list(self.sensitive_targets),
            "lease_eligible": bool(self.lease_options),
            "lease_options": [opt.to_json() for opt in self.lease_options],
        }
        if isinstance(self.user_goal, str) and self.user_goal.strip():
            payload["user_goal"] = self.user_goal.strip()
        if self.session_context:
            payload["session_context"] = list(self.session_context)
        if self.session_context_omitted:
            payload["session_context_omitted"] = self.session_context_omitted
        if self.sensitive_targets_omitted:
            payload["sensitive_targets_omitted"] = self.sensitive_targets_omitted
        return payload


def _validate_grant_bounds(
    approved_by: Any,
    ttl_seconds: Any,
    max_uses: Any,
    *,
    max_ttl_limit: int = MAX_GRANT_TTL_SECONDS,
    max_uses_limit: int = MAX_GRANT_USES,
) -> str:
    if not isinstance(approved_by, str) or not 0 < len(approved_by.strip()) <= 128:
        raise ValueError("'approved_by' must be a non-empty string of at most 128 characters.")
    for name, value, limit in (
        ("ttl_seconds", ttl_seconds, max_ttl_limit),
        ("max_uses", max_uses, max_uses_limit),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= limit:
            raise ValueError(f"'{name}' must be an integer between 1 and {limit}.")
    return approved_by.strip()


@dataclass
class _SessionHistory:
    entries: deque[str] = field(default_factory=lambda: deque(maxlen=MAX_SESSION_CONTEXT_ITEMS))
    total: int = 0


class PendingApprovals:
    """Thread-safe store of calls waiting for a human. Identical calls share one pending entry."""

    def __init__(
        self,
        authorizer: Authorizer,
        *,
        max_pending: int = MAX_PENDING,
        user_goal: str | None = None,
    ) -> None:
        self.authorizer = authorizer
        self.max_pending = max_pending
        self._user_goal = validate_operator_goal(user_goal)
        self._lock = threading.Lock()
        self._pending: dict[str, PendingApproval] = {}
        self._session_history: OrderedDict[str, _SessionHistory] = OrderedDict()

    def record_session_call(self, request: ToolCallRequest, *, outcome: CallOutcome = "ok") -> None:
        """Record a call the gateway sent to a server into the bounded per-session history."""
        entry = format_session_context_entry(
            request.mcp_server,
            request.tool_name,
            request.arguments,
            outcome=outcome,
            scrub=self.authorizer.audit.scrub_text,
        )
        with self._lock:
            history = self._session_history.get(request.session_id)
            if history is None:
                history = self._session_history[request.session_id] = _SessionHistory()
            history.entries.append(entry)
            history.total += 1
            self._session_history.move_to_end(request.session_id)
            while len(self._session_history) > MAX_TRACKED_CONTEXT_SESSIONS:
                self._session_history.popitem(last=False)

    def get_session_context(self, session_id: str) -> tuple[str, ...]:
        """Return the bounded recent call summaries recorded for `session_id`."""
        with self._lock:
            return self._context_locked(session_id)[0]

    def _context_locked(self, session_id: str) -> tuple[tuple[str, ...], int]:
        history = self._session_history.get(session_id)
        if history is None:
            return (), 0
        return tuple(history.entries), history.total - len(history.entries)

    def add(
        self,
        request: ToolCallRequest,
        result: AuthorizationResult,
        *,
        now: datetime | None = None,
        user_goal: str | None = None,
        session_context: Sequence[str] | None = None,
    ) -> PendingApproval:
        check_time = now or utc_now()
        args_sha256 = hash_arguments(request.arguments)
        key = (
            request.session_id,
            request.mcp_server,
            effective_mcp_method(request.tool_name, request.mcp_method),
            request.tool_name,
            canonical_json(request.arguments),
        )
        scrub = self.authorizer.audit.scrub_text
        raw_taints = self.authorizer.get_taint_sources(request.session_id)[:MAX_TAINT_SOURCES_IN_PENDING]
        taint_entries = tuple(scrub(f"{src.source_type}:{src.origin}") for src in raw_taints)
        scrubbed_reasons = tuple(scrub(r) for r in result.reasons)
        display_args = _scrub_json_value(request.arguments, scrub)
        raw_goal = validate_operator_goal(user_goal) if user_goal is not None else self._user_goal
        resolved_goal = _bound_text(scrub(raw_goal), MAX_USER_GOAL_CHARS) if raw_goal is not None else None
        sensitive_targets, targets_omitted = select_sensitive_targets(
            request.arguments, user_goal=resolved_goal, scrub=scrub
        )
        explicit_context: tuple[str, ...] | None = None
        if session_context is not None:
            ctx_items: list[str] = []
            for item in session_context:
                if isinstance(item, str) and item.strip():
                    ctx_items.append(_bound_text(scrub(item), MAX_SESSION_CONTEXT_ENTRY_CHARS))
                    if len(ctx_items) >= MAX_SESSION_CONTEXT_ITEMS:
                        break
            explicit_context = tuple(ctx_items)
        with self._lock:
            self._expire(check_time)
            context, context_omitted = (
                (explicit_context, 0) if explicit_context is not None else self._context_locked(request.session_id)
            )
            for existing in self._pending.values():
                if key == (
                    existing.session_id,
                    existing.mcp_server,
                    effective_mcp_method(existing.tool_name, existing.mcp_method),
                    existing.tool_name,
                    canonical_json(existing.arguments),
                ):
                    # The session has moved on since this call was first held: show the approver its current state.
                    # Lease offers have random IDs, so keep them unless the taint level that limits them changed.
                    refreshed = replace(
                        existing,
                        reasons=scrubbed_reasons,
                        risk_tier=result.risk_tier.value,
                        tainted=result.tainted,
                        taint_level=result.taint_level.value,
                        taint_sources=taint_entries,
                        lease_options=(
                            existing.lease_options
                            if existing.taint_level == result.taint_level.value
                            else _derive_lease_options(self.authorizer, request, result)
                        ),
                        session_context=context,
                        session_context_omitted=context_omitted,
                    )
                    self._pending[existing.approval_id] = refreshed
                    return refreshed
            if len(self._pending) >= self.max_pending:
                oldest = min(self._pending.values(), key=lambda p: p.created_at)
                del self._pending[oldest.approval_id]
            lease_options = _derive_lease_options(self.authorizer, request, result)
            pending = PendingApproval(
                approval_id=f"apr_{secrets.token_urlsafe(12)}",
                session_id=request.session_id,
                mcp_server=request.mcp_server,
                tool_name=request.tool_name,
                arguments=dict(request.arguments),
                reasons=scrubbed_reasons,
                audit_id=result.audit_id,
                created_at=check_time,
                mcp_method=request.mcp_method,
                risk_tier=result.risk_tier.value,
                tainted=result.tainted,
                taint_level=result.taint_level.value,
                taint_sources=taint_entries,
                arguments_sha256=args_sha256,
                sensitive_targets=sensitive_targets,
                sensitive_targets_omitted=targets_omitted,
                lease_options=lease_options,
                user_goal=resolved_goal,
                session_context=context,
                session_context_omitted=context_omitted,
                display_arguments=display_args,
            )
            self._pending[pending.approval_id] = pending
            return pending

    def list(self, *, now: datetime | None = None) -> list[PendingApproval]:
        with self._lock:
            self._expire(now or utc_now())
            return sorted(self._pending.values(), key=lambda p: p.created_at)

    def _issue_and_audit(
        self,
        pending: PendingApproval,
        *,
        approved_by: str,
        ttl_seconds: int,
        max_uses: int,
        check_time: datetime,
        batch_id: str | None = None,
    ) -> ApprovalGrant:
        grant = self.authorizer.issue_grant(
            session_id=pending.session_id,
            tool_name=pending.tool_name,
            mcp_server=pending.mcp_server,
            mcp_method=pending.mcp_method,
            arguments=pending.arguments,
            approved_by=approved_by,
            ttl_seconds=ttl_seconds,
            max_uses=max_uses,
            now=check_time,
        )
        self._audit_grant(pending, grant, approved_by=approved_by, batch_id=batch_id)
        return grant

    def _audit_grant(
        self,
        pending: PendingApproval,
        grant: ApprovalGrant,
        *,
        approved_by: str,
        batch_id: str | None = None,
    ) -> None:
        reason = (
            f"Human approver '{approved_by}' approved {pending.approval_id} in batch {batch_id}."
            if batch_id is not None
            else f"Human approver '{approved_by}' approved {pending.approval_id}."
        )
        self.authorizer.record_approval_decision(
            session_id=pending.session_id,
            tool_name=pending.tool_name,
            mcp_server=pending.mcp_server,
            arguments=pending.arguments,
            decision="approval_granted",
            risk_tier=pending.risk_tier,
            tainted=pending.tainted,
            taint_sources=pending.taint_sources,
            reasons=(reason,),
            grant_id=grant.grant_id,
        )

    def _audit_rejection(
        self,
        pending: PendingApproval,
        *,
        actor: str,
        batch_id: str | None = None,
    ) -> None:
        reason = (
            f"Human approver '{actor}' rejected {pending.approval_id} in batch {batch_id}."
            if batch_id is not None
            else f"Human approver '{actor}' rejected {pending.approval_id}."
        )
        self.authorizer.record_approval_decision(
            session_id=pending.session_id,
            tool_name=pending.tool_name,
            mcp_server=pending.mcp_server,
            arguments=pending.arguments,
            decision="approval_rejected",
            risk_tier=pending.risk_tier,
            tainted=pending.tainted,
            taint_sources=pending.taint_sources,
            reasons=(reason,),
        )

    def approve(
        self,
        approval_id: str,
        *,
        approved_by: str,
        ttl_seconds: int = 900,
        max_uses: int = 1,
        arguments_sha256: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalGrant:
        clean_actor = _validate_grant_bounds(approved_by, ttl_seconds, max_uses)
        if arguments_sha256 is not None and (
            not isinstance(arguments_sha256, str) or _SHA256_HEX_RE.fullmatch(arguments_sha256) is None
        ):
            raise ValueError("'arguments_sha256' must be a 64-character lowercase hex digest.")
        check_time = now or utc_now()
        with self._lock:
            self._expire(check_time)
            if approval_id not in self._pending:
                raise KeyError(approval_id)
            pending = self._pending[approval_id]
            if arguments_sha256 is not None:
                expected_sha = pending.arguments_sha256 or hash_arguments(pending.arguments)
                if not hmac.compare_digest(expected_sha, arguments_sha256):
                    raise BatchConflictError(f"arguments_sha256 mismatch for {approval_id}; re-fetch /v1/pending.")
            del self._pending[approval_id]
        return self._issue_and_audit(
            pending,
            approved_by=clean_actor,
            ttl_seconds=ttl_seconds,
            max_uses=max_uses,
            check_time=check_time,
        )

    def approve_lease(
        self,
        approval_id: str,
        *,
        lease_option_id: str,
        arguments_sha256: str,
        approved_by: str,
        ttl_seconds: int = DEFAULT_LEASE_TTL_SECONDS,
        max_uses: int = DEFAULT_LEASE_MAX_USES,
        now: datetime | None = None,
    ) -> ApprovalGrant:
        """Issue one server-derived bounded lease option after confirming exact hash echo and non-EXTERNAL taint."""
        clean_actor = _validate_grant_bounds(
            approved_by,
            ttl_seconds,
            max_uses,
            max_ttl_limit=MAX_LEASE_TTL_SECONDS,
            max_uses_limit=MAX_LEASE_USES,
        )
        if not isinstance(lease_option_id, str) or not lease_option_id:
            raise ValueError("'lease_option_id' must be a non-empty string.")
        if not isinstance(arguments_sha256, str) or _SHA256_HEX_RE.fullmatch(arguments_sha256) is None:
            raise ValueError("'arguments_sha256' (64-char hex digest) is required when issuing a lease.")
        check_time = now or utc_now()
        with self._lock:
            self._expire(check_time)
            if approval_id not in self._pending:
                raise KeyError(approval_id)
            pending = self._pending[approval_id]
            expected_sha = pending.arguments_sha256 or hash_arguments(pending.arguments)
            if not hmac.compare_digest(expected_sha, arguments_sha256):
                raise BatchConflictError(f"arguments_sha256 mismatch for {approval_id}; re-fetch /v1/pending.")
            matched_offer = next(
                (opt for opt in pending.lease_options if hmac.compare_digest(opt.lease_option_id, lease_option_id)),
                None,
            )
            if matched_offer is None:
                raise ValueError(f"Lease option '{lease_option_id}' is invalid or unavailable for {approval_id}.")
            if self.authorizer.get_taint_level(pending.session_id) == TaintLevel.EXTERNAL:
                raise ValueError(
                    "Refusing scoped lease because session taint escalated to EXTERNAL; approve exact call instead."
                )
            validate_strict_lease_globs(
                matched_offer.path_globs,
                allowed_extensions=NON_EXECUTABLE_WRITE_EXTENSIONS,
            )
            grant = self.authorizer.issue_scoped_lease(
                session_id=pending.session_id,
                tool_name=pending.tool_name,
                path_globs=matched_offer.path_globs,
                approved_by=clean_actor,
                mcp_server=pending.mcp_server,
                mcp_method=pending.mcp_method,
                ttl_seconds=ttl_seconds,
                max_uses=max_uses,
                max_taint_level=TaintLevel.WORKSPACE,
                now=check_time,
            )
            del self._pending[approval_id]
            return grant

    def reject(
        self,
        approval_id: str,
        *,
        rejected_by: str | None = None,
        now: datetime | None = None,
    ) -> None:
        actor = "approver"
        if rejected_by is not None:
            if not isinstance(rejected_by, str) or not 0 < len(rejected_by.strip()) <= 128:
                raise ValueError("'rejected_by' must be a non-empty string of at most 128 characters.")
            actor = rejected_by.strip()
        check_time = now or utc_now()
        with self._lock:
            self._expire(check_time)
            pending = self._pending.pop(approval_id)  # KeyError when unknown or expired
        self._audit_rejection(pending, actor=actor)

    def apply_batch(
        self,
        decisions: Sequence[BatchDecisionItem],
        *,
        approved_by: str | None = None,
        now: datetime | None = None,
    ) -> tuple[str, builtins.list[BatchDecisionResult]]:  # `list` is shadowed by the method above
        """Atomically pre-validate all batch decisions (IDs, expiry, arguments_sha256) before issuing grants."""
        if not 1 <= len(decisions) <= MAX_BATCH_DECISIONS:
            raise ValueError(f"'decisions' must contain between 1 and {MAX_BATCH_DECISIONS} items.")

        has_approve = any(item.action == "approve" for item in decisions)
        clean_actor: str | None = None
        if approved_by is not None:
            if not isinstance(approved_by, str) or not 0 < len(approved_by.strip()) <= 128:
                raise ValueError("'approved_by' must be a non-empty string of at most 128 characters.")
            clean_actor = approved_by.strip()
        elif has_approve:
            raise ValueError("'approved_by' is required when approving items in a batch.")

        seen_ids: set[str] = set()
        for item in decisions:
            if not isinstance(item.approval_id, str) or _APPROVAL_ID_RE.fullmatch(item.approval_id) is None:
                raise ValueError(f"Invalid approval_id '{item.approval_id}'.")
            if item.approval_id in seen_ids:
                raise ValueError(f"Duplicate approval_id '{item.approval_id}' in batch.")
            seen_ids.add(item.approval_id)
            if item.action not in ("approve", "reject"):
                raise ValueError(f"Invalid action '{item.action}' for {item.approval_id}.")
            if item.action == "approve":
                if (
                    not isinstance(item.arguments_sha256, str)
                    or _SHA256_HEX_RE.fullmatch(item.arguments_sha256) is None
                ):
                    raise ValueError(
                        f"'arguments_sha256' must be a 64-char hex digest for approve item {item.approval_id}."
                    )
                _validate_grant_bounds(clean_actor, item.ttl_seconds, item.max_uses)

        check_time = now or utc_now()
        staged: list[tuple[BatchDecisionItem, PendingApproval]] = []
        grants_by_id: dict[str, ApprovalGrant] = {}
        with self._lock:
            self._expire(check_time)
            for item in decisions:
                if item.approval_id not in self._pending:
                    raise BatchNotFoundError(f"Approval ID '{item.approval_id}' is unknown or expired.")
            for item in decisions:
                pending = self._pending[item.approval_id]
                if item.action == "approve":
                    expected_sha = pending.arguments_sha256 or hash_arguments(pending.arguments)
                    provided_sha = item.arguments_sha256 or ""
                    if not hmac.compare_digest(expected_sha, provided_sha):
                        raise BatchConflictError(
                            f"arguments_sha256 mismatch for {item.approval_id}; re-fetch /v1/pending."
                        )
                staged.append((item, pending))
            approve_pairs = [(item, pending) for item, pending in staged if item.action == "approve"]
            if approve_pairs:
                if clean_actor is None:
                    raise ValueError("'approved_by' is required when approving items in a batch.")
                try:
                    # All grants are stored in one step, before anything leaves the queue: if one call's session
                    # has ended, no grant is issued and every item stays pending.
                    issued = self.authorizer.issue_grants(
                        [
                            GrantRequest(
                                session_id=pending.session_id,
                                tool_name=pending.tool_name,
                                arguments=pending.arguments,
                                mcp_server=pending.mcp_server,
                                mcp_method=pending.mcp_method,
                                ttl_seconds=item.ttl_seconds,
                                max_uses=item.max_uses,
                            )
                            for item, pending in approve_pairs
                        ],
                        approved_by=clean_actor,
                        now=check_time,
                    )
                except KeyError as exc:
                    raise BatchNotFoundError(
                        "A held call in this batch belongs to a session that has ended; nothing was applied."
                    ) from exc
                grants_by_id = {
                    pending.approval_id: grant for (_, pending), grant in zip(approve_pairs, issued, strict=True)
                }
            for item, _ in staged:
                del self._pending[item.approval_id]

        batch_id = f"bat_{secrets.token_urlsafe(12)}"
        results: list[BatchDecisionResult] = []
        actor = clean_actor or "approver"
        for item, pending in staged:
            if item.action == "approve":
                grant = grants_by_id[pending.approval_id]
                self._audit_grant(pending, grant, approved_by=actor, batch_id=batch_id)
                results.append(
                    BatchDecisionResult(
                        approval_id=pending.approval_id,
                        action="approve",
                        grant_id=grant.grant_id,
                        max_uses=grant.max_uses,
                        expires_at=grant.expires_at.isoformat(),
                    )
                )
            else:
                self._audit_rejection(pending, actor=actor, batch_id=batch_id)
                results.append(BatchDecisionResult(approval_id=pending.approval_id, action="reject", rejected=True))
        return batch_id, results

    def _expire(self, now: datetime | None = None) -> None:
        cutoff = (now or utc_now()) - timedelta(seconds=PENDING_TTL_SECONDS)
        for approval_id in [p.approval_id for p in self._pending.values() if p.created_at <= cutoff]:
            del self._pending[approval_id]


_SAFE_HTTP_ERRORS: dict[int, str] = {
    HTTPStatus.BAD_REQUEST: "Bad request.",
    HTTPStatus.METHOD_NOT_ALLOWED: "Method not allowed.",
    HTTPStatus.REQUEST_URI_TOO_LONG: "Request URI too long.",
    HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE: "Request header fields too large.",
    HTTPStatus.HTTP_VERSION_NOT_SUPPORTED: "HTTP version not supported.",
}


class DeadlineRequestHandler(BaseHTTPRequestHandler):
    """Request handler with a per-read idle timeout plus a total deadline for the whole connection.

    At the deadline the socket is shut down, which wakes any read or write blocked on it, so the handler finishes
    and its `BoundedApprovalServer` slot is released.
    """

    server: BoundedApprovalServer
    timeout = APPROVAL_SOCKET_TIMEOUT_SECONDS

    def version_string(self) -> str:
        """Suppress Python/BaseHTTP version banners from Server response headers."""
        return "mellyn"

    def parse_request(self) -> bool:
        """Parse an HTTP/1.x request fail-closed (rejects HTTP/0.9 headerless requests)."""
        if not super().parse_request():
            return False
        if getattr(self, "request_version", "") == "HTTP/0.9":
            self.request_version = "HTTP/1.1"
            self.send_error(HTTPStatus.BAD_REQUEST, "HTTP/0.9 is not supported.")
            self.close_connection = True
            return False
        return True

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        """Return fixed JSON errors (mapping 501->405) without echoing request syntax or HTML."""
        del message, explain
        effective_code = (
            int(HTTPStatus.METHOD_NOT_ALLOWED) if int(code) == int(HTTPStatus.NOT_IMPLEMENTED) else int(code)
        )
        safe_msg = _SAFE_HTTP_ERRORS.get(effective_code, "Invalid request.")
        if getattr(self, "request_version", "") == "HTTP/0.9":
            self.request_version = "HTTP/1.1"
        payload = json.dumps({"error": safe_msg}).encode("utf-8")
        self.send_response(effective_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if effective_code == int(HTTPStatus.METHOD_NOT_ALLOWED):
            self.send_header("Allow", "GET, POST")
        self.end_headers()
        if getattr(self, "command", None) != "HEAD" and effective_code not in (
            int(HTTPStatus.NO_CONTENT),
            int(HTTPStatus.NOT_MODIFIED),
        ):
            self.wfile.write(payload)
        self.close_connection = True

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


class BoundedApprovalServer(ThreadingHTTPServer):
    """A threading HTTP server that caps concurrent connections and gives each one a total deadline.

    Over the cap, a new connection is closed at once instead of queueing a thread. Together with the deadline in
    `DeadlineRequestHandler`, a local process can still compete for slots but can no longer hold them forever.
    """

    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[DeadlineRequestHandler],
        *,
        max_connections: int = MAX_CONCURRENT_APPROVAL_CONNECTIONS,
        request_deadline_seconds: float = APPROVAL_REQUEST_DEADLINE_SECONDS,
    ) -> None:
        if max_connections <= 0:
            raise ValueError("max_connections must be positive.")
        if not request_deadline_seconds > 0:
            raise ValueError("request_deadline_seconds must be positive.")
        self._conn_semaphore = threading.BoundedSemaphore(max_connections)
        self.request_deadline_seconds = float(request_deadline_seconds)
        super().__init__(server_address, handler_class)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_semaphore.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conn_semaphore.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_semaphore.release()


class _ApprovalHandler(DeadlineRequestHandler):
    server: ApprovalHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        """Silence the default per-request stderr logging."""

    def _send(self, status: HTTPStatus, body: dict[str, Any]) -> None:
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _authorized(self) -> bool:
        if not self.server.credentials.verify(self.headers.get(API_KEY_HEADER), Role.APPROVER):
            self._send(HTTPStatus.FORBIDDEN, {"error": "An approver key is required."})
            return False
        return True

    def _read_json(self) -> dict[str, Any] | None:
        raw_body, err_status, err_msg = read_bounded_http_body(self.headers, self.rfile, max_bytes=MAX_BODY_BYTES)
        if err_status is not None or raw_body is None:
            self._send(err_status or HTTPStatus.BAD_REQUEST, {"error": err_msg or "Invalid request body."})
            return None
        try:
            body = strict_json_loads(raw_body or b"{}")
        except ValueError:  # includes StrictJsonError (also for over-deep nesting) and UnicodeDecodeError
            body = None
        if not isinstance(body, dict):
            self._send(HTTPStatus.BAD_REQUEST, {"error": "Body must be a JSON object."})
            return None
        return body

    def do_GET(self) -> None:
        if not self._authorized():
            return
        raw_body, err_status, err_msg = read_bounded_http_body(self.headers, self.rfile, max_bytes=0)
        if err_status is not None or raw_body:
            self._send(err_status or HTTPStatus.BAD_REQUEST, {"error": err_msg or "GET body is not allowed."})
            return
        if parse_approval_route("GET", self.path) is None:
            self._send(HTTPStatus.NOT_FOUND, {"error": "Not found."})
            return
        self._send(HTTPStatus.OK, {"pending": [p.to_json() for p in self.server.approvals.list()]})

    def _handle_batch(self, body: dict[str, Any]) -> None:
        try:
            extra_top = set(body.keys()) - {"approved_by", "decisions"}
            if extra_top:
                raise ValueError(f"Unexpected keys in batch payload: {sorted(extra_top)}.")
            raw_decisions = body.get("decisions")
            if not isinstance(raw_decisions, list):
                raise ValueError("'decisions' must be a JSON array.")
            items: list[BatchDecisionItem] = []
            for entry in raw_decisions:
                if not isinstance(entry, dict):
                    raise ValueError("Each item in 'decisions' must be a JSON object.")
                action = entry.get("action")
                if action == "approve":
                    allowed_keys = {"approval_id", "action", "arguments_sha256", "ttl_seconds", "max_uses"}
                elif action == "reject":
                    allowed_keys = {"approval_id", "action"}
                else:
                    raise ValueError(f"Invalid decision action '{action}'; expected 'approve' or 'reject'.")
                extra_item = set(entry.keys()) - allowed_keys
                if extra_item:
                    raise ValueError(f"Unexpected keys in {action} item: {sorted(extra_item)}.")
                approval_id = entry.get("approval_id")
                if not isinstance(approval_id, str):
                    raise ValueError("'approval_id' must be a string.")
                items.append(
                    BatchDecisionItem(
                        approval_id=approval_id,
                        action=action,
                        arguments_sha256=entry.get("arguments_sha256"),
                        ttl_seconds=entry.get("ttl_seconds", 900),
                        max_uses=entry.get("max_uses", 1),
                    )
                )
            batch_id, results = self.server.approvals.apply_batch(
                items,
                approved_by=body.get("approved_by"),
            )
        except BatchConflictError as exc:
            self._send(HTTPStatus.CONFLICT, {"error": str(exc)})
            return
        except BatchNotFoundError as exc:
            message = exc.args[0] if exc.args else "One or more approval IDs are unknown or expired."
            self._send(HTTPStatus.NOT_FOUND, {"error": str(message)})
            return
        except AuditChainError:
            self._send(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "Decisions were applied, but writing them to the audit ledger failed."},
            )
            return
        except ValueError as exc:
            self._send(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        serialized: list[dict[str, Any]] = []
        for res in results:
            entry_out: dict[str, Any] = {"approval_id": res.approval_id, "action": res.action}
            if res.action == "approve":
                entry_out.update({"grant_id": res.grant_id, "max_uses": res.max_uses, "expires_at": res.expires_at})
            else:
                entry_out["rejected"] = res.rejected
            serialized.append(entry_out)
        self._send(HTTPStatus.OK, {"batch_id": batch_id, "results": serialized})

    def do_POST(self) -> None:
        if not self._authorized():
            return
        parsed_route = parse_approval_route("POST", self.path)
        if parsed_route is None:
            self._send(HTTPStatus.NOT_FOUND, {"error": "Not found."})
            return
        body = self._read_json()
        if body is None:
            return
        approval_id, action = parsed_route
        if action == "batch":
            self._handle_batch(body)
            return
        if approval_id is None:
            self._send(HTTPStatus.NOT_FOUND, {"error": "Not found."})
            return
        try:
            if action == "reject":
                rejected_by = body.get("rejected_by")
                self.server.approvals.reject(approval_id, rejected_by=rejected_by)
                self._send(HTTPStatus.OK, {"approval_id": approval_id, "rejected": True})
                return
            extra_keys = set(body.keys()) - _SINGLE_APPROVE_ALLOWED_KEYS
            if extra_keys:
                raise ValueError(f"Unexpected keys in approve payload: {sorted(extra_keys)}.")
            approved_by = body.get("approved_by")
            lease_option_id = body.get("lease_option_id")
            provided_sha = body.get("arguments_sha256")
            if lease_option_id is not None:
                ttl_seconds = body.get("ttl_seconds", DEFAULT_LEASE_TTL_SECONDS)
                max_uses = body.get("max_uses", DEFAULT_LEASE_MAX_USES)
                try:
                    grant = self.server.approvals.approve_lease(
                        approval_id,
                        lease_option_id=lease_option_id,
                        arguments_sha256=provided_sha if isinstance(provided_sha, str) else "",
                        approved_by=approved_by if isinstance(approved_by, str) else "",
                        ttl_seconds=ttl_seconds,
                        max_uses=max_uses,
                    )
                except AuditChainError:
                    self._send(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        {"error": "Lease was not issued because writing to the audit ledger failed."},
                    )
                    return
                self._send(
                    HTTPStatus.OK,
                    {
                        "approval_id": approval_id,
                        "grant_id": grant.grant_id,
                        "lease": True,
                        "scope_path_globs": list(grant.scope_path_globs or ()),
                        "max_taint_level": grant.max_taint_level.value if grant.max_taint_level else "workspace",
                        "max_uses": grant.max_uses,
                        "expires_at": grant.expires_at.isoformat(),
                    },
                )
                return
            ttl_seconds = body.get("ttl_seconds", 900)
            max_uses = body.get("max_uses", 1)
            clean_actor = _validate_grant_bounds(approved_by, ttl_seconds, max_uses)
            grant = self.server.approvals.approve(
                approval_id,
                approved_by=clean_actor,
                ttl_seconds=ttl_seconds,
                max_uses=max_uses,
                arguments_sha256=provided_sha,
            )
        except BatchConflictError as exc:
            self._send(HTTPStatus.CONFLICT, {"error": str(exc)})
            return
        except KeyError:
            self._send(HTTPStatus.NOT_FOUND, {"error": "Unknown or expired approval ID."})
            return
        except ValueError as exc:
            self._send(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        except AuditChainError:
            self._send(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "The decision was applied, but writing it to the audit ledger failed."},
            )
            return
        self._send(
            HTTPStatus.OK,
            {
                "approval_id": approval_id,
                "grant_id": grant.grant_id,
                "max_uses": grant.max_uses,
                "expires_at": grant.expires_at.isoformat(),
            },
        )


# 0.0.0.0 is only for the internal-only gateway container (reached through mellyn-approval-relay).
ALLOWED_BIND_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "0.0.0.0"})  # noqa: S104 - see above


class ApprovalHTTPServer(BoundedApprovalServer):
    def __init__(
        self,
        approvals: PendingApprovals,
        credentials: CredentialConfig,
        port: int = 0,
        *,
        host: str = "127.0.0.1",
        max_connections: int = MAX_CONCURRENT_APPROVAL_CONNECTIONS,
        request_deadline_seconds: float = APPROVAL_REQUEST_DEADLINE_SECONDS,
    ) -> None:
        # Loopback by default on bare metal; 0.0.0.0 is used only inside an internal-only container behind
        # mellyn-approval-relay. Either way, Role.APPROVER HMAC verification is what authorizes an approval.
        if host not in ALLOWED_BIND_HOSTS:
            raise ValueError(f"ApprovalHTTPServer host must be one of {sorted(ALLOWED_BIND_HOSTS)}, got '{host}'.")
        super().__init__(
            (host, port),
            _ApprovalHandler,
            max_connections=max_connections,
            request_deadline_seconds=request_deadline_seconds,
        )
        self.approvals = approvals
        self.credentials = credentials

    @property
    def url(self) -> str:
        # Always the loopback form: the approver CLI only talks to loopback, and when the server is bound to
        # 0.0.0.0 inside the gateway container it is reached as 127.0.0.1 there, or through the relay's
        # 127.0.0.1 port on the host.
        return f"http://127.0.0.1:{self.server_address[1]}"

    def start_in_background(self) -> threading.Thread:
        thread = threading.Thread(target=self.serve_forever, name="mellyn-approvals", daemon=True)
        thread.start()
        return thread
