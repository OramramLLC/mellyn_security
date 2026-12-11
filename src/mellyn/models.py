"""Core domain models for the Mellyn Security Tool-Call Authorizer."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(UTC)


_MAX_NORMALIZE_JSON_DEPTH = 128


def _normalize_json_tree(value: Any, *, _depth: int = 0) -> Any:
    """
    Validate that `value` consists exclusively of strict RFC 8259 JSON types and return canonical
    plain-JSON containers (`tuple` -> `list`, mapping -> `dict`, `-0.0` -> `0.0`).

    Rejects NaN/Infinity floats, non-string mapping keys, nesting beyond `_MAX_NORMALIZE_JSON_DEPTH`,
    and arbitrary Python objects so serialization never falls back to lossy stringification (`default=str`).
    """
    if _depth > _MAX_NORMALIZE_JSON_DEPTH:
        raise ValueError(f"JSON nesting is deeper than {_MAX_NORMALIZE_JSON_DEPTH} levels.")
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float (NaN or Infinity) is not permitted in JSON values.")
        return 0.0 if value == 0.0 else value
    if isinstance(value, list | tuple):
        return [_normalize_json_tree(item, _depth=_depth + 1) for item in value]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("Tool argument mapping keys must be strings.")
            out[key] = _normalize_json_tree(item, _depth=_depth + 1)
        return out
    raise TypeError(f"Unsupported non-JSON value of type '{type(value).__name__}'.")


def canonical_json_value(value: Any) -> str:
    """
    Deterministic RFC 8259 JSON string for any strict JSON scalar, array, or object.

    Preserves exact JSON scalar types (`"true"` != `"1"` != `"1.0"`), treats tuples and lists
    identically, sorts object keys, and canonicalizes `-0.0` to `0.0`.
    """
    return json.dumps(_normalize_json_tree(value), sort_keys=True, separators=(",", ":"), allow_nan=False)


def validate_json_value(value: Any) -> None:
    """Ensure a value consists exclusively of strict RFC 8259 JSON types."""
    _normalize_json_tree(value)


def canonical_json(arguments: Mapping[str, Any]) -> str:
    """Deterministic RFC 8259 JSON form of tool arguments, used for exact matching and hashing."""
    if not isinstance(arguments, Mapping):
        raise TypeError("Tool arguments must be a mapping.")
    return canonical_json_value(arguments)


class RiskTier(StrEnum):
    """Risk classification for agent and MCP tools."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Decision(StrEnum):
    """Deterministic authorization outcome."""

    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


class TaintLevel(StrEnum):
    """Ordered taint provenance tier for an agent session."""

    CLEAN = "clean"
    WORKSPACE = "workspace"
    EXTERNAL = "external"


_TAINT_RANK: dict[TaintLevel, int] = {
    TaintLevel.CLEAN: 0,
    TaintLevel.WORKSPACE: 1,
    TaintLevel.EXTERNAL: 2,
}


def taint_level_rank(level: TaintLevel) -> int:
    """Return numeric ordering rank for `level` (`CLEAN < WORKSPACE < EXTERNAL`)."""
    return _TAINT_RANK[level]


def max_taint_level(a: TaintLevel, b: TaintLevel) -> TaintLevel:
    """Return the stricter of two taint provenance tiers."""
    return a if _TAINT_RANK[a] >= _TAINT_RANK[b] else b


@dataclass(frozen=True)
class TaintSource:
    """Record of untrusted or workspace-derived content entering an agent session."""

    source_type: str
    origin: str
    recorded_at: datetime = field(default_factory=utc_now)
    provenance: TaintLevel = TaintLevel.EXTERNAL

    def __post_init__(self) -> None:
        if self.provenance == TaintLevel.CLEAN:
            raise ValueError("TaintSource provenance cannot be 'clean'.")


@dataclass(frozen=True)
class RiskSignals:
    """Supporting probabilistic signals. Signals can escalate risk, never grant access."""

    injection_score: float = 0.0
    dlp_secret_detected: bool = False
    notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if isinstance(self.injection_score, bool) or not 0.0 <= self.injection_score <= 1.0:
            raise ValueError("injection_score must be between 0.0 and 1.0")


def effective_mcp_method(tool_name: str, mcp_method: str | None) -> str:
    """Return the MCP operation identity ('tools/call' vs 'resources/read') for policy and grant matching."""
    if mcp_method is not None:
        return mcp_method
    return "resources/read" if tool_name == "resources/read" else "tools/call"


@dataclass(frozen=True)
class ToolCallRequest:
    """A single tool or MCP invocation submitted for authorization."""

    session_id: str
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    mcp_server: str | None = None
    signals: RiskSignals = field(default_factory=RiskSignals)
    mcp_method: str | None = None


_GLOB_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def validate_scoped_path_globs(globs: Sequence[str]) -> tuple[str, ...]:
    """
    Validate and normalize workspace-relative POSIX path globs for bounded capability leases.

    Refuses empty sequences, control characters, backslashes, leading slashes, Windows drive
    prefixes, empty path segments, `.`, and `..` parent traversal segments.
    """
    if isinstance(globs, str | bytes) or not globs:
        raise ValueError("path_globs must be a non-empty list of POSIX glob strings.")
    cleaned: list[str] = []
    for raw in globs:
        if not isinstance(raw, str):
            raise ValueError("Each path_globs entry must be a string.")
        pat = raw.strip()
        if not pat:
            raise ValueError("path_globs entries cannot be empty.")
        if _GLOB_CTRL_RE.search(pat):
            raise ValueError("path_globs entry contains control characters.")
        if "\\" in pat:
            raise ValueError("path_globs must use forward slashes ('/'), not backslashes.")
        if pat.startswith("/"):
            raise ValueError("path_globs must be workspace-relative (no leading '/').")
        if _WINDOWS_DRIVE_RE.match(pat):
            raise ValueError("path_globs must be workspace-relative (no Windows drive prefix).")
        segments = pat.split("/")
        if any(seg in ("", ".", "..") for seg in segments):
            raise ValueError(f"path_globs entry '{pat}' contains invalid or traversal segments.")
        cleaned.append(pat)
    return tuple(cleaned)


def validate_strict_lease_globs(
    globs: Sequence[str],
    *,
    allowed_extensions: frozenset[str],
) -> tuple[str, ...]:
    """
    Strictly validate operator-issued lease globs to prevent root-wide or executable-file wildcards:
    1. Every entry passes `validate_scoped_path_globs` (workspace-relative POSIX, no `..` or control chars).
    2. Forbids recursive `**` anywhere and requires at least one literal parent directory (`len >= 2`)
       with no `*` or `?` wildcards in any directory segment before the filename.
    3. Requires a literal dot-extension (no wildcards in extension) belonging to `allowed_extensions`.
    """
    cleaned = validate_scoped_path_globs(globs)
    for pat in cleaned:
        segments = pat.split("/")
        if "**" in segments:
            raise ValueError(f"Lease glob '{pat}' may not use recursive '**' wildcards.")
        if len(segments) < 2:
            raise ValueError(f"Lease glob '{pat}' must specify at least one literal directory prefix.")
        if any("*" in seg or "?" in seg for seg in segments[:-1]):
            raise ValueError(f"Lease glob '{pat}' may not use wildcards in directory segments.")
        filename = segments[-1]
        dot_idx = filename.rfind(".")
        if dot_idx < 0 or dot_idx == len(filename) - 1:
            raise ValueError(f"Lease glob '{pat}' must end with an explicit non-executable extension.")
        ext = filename[dot_idx:].lower()
        if "*" in ext or "?" in ext or ext not in allowed_extensions:
            raise ValueError(f"Lease glob extension '{ext}' is not permitted for scoped leases.")
    return cleaned


def _compile_scoped_glob_regex(glob_pattern: str) -> re.Pattern[str]:
    """Compile a validated POSIX workspace glob into a segment-strict ReDoS-safe anchored regex."""
    raw_segments = glob_pattern.split("/")
    segments: list[str] = []
    for seg in raw_segments:
        if seg == "**" and segments and segments[-1] == "**":
            continue
        segments.append(seg)

    parts: list[str] = ["^"]
    for idx, seg in enumerate(segments):
        if seg == "**":
            if idx == len(segments) - 1:
                parts.append("(?:/.*)?" if idx > 0 else ".*")
            elif idx == 0:
                parts.append("(?:[^/]+/)*")
            else:
                parts.append("/(?:[^/]+/)*")
        else:
            if idx > 0 and segments[idx - 1] != "**":
                parts.append("/")
            for ch in seg:
                if ch == "*":
                    parts.append("[^/]*")
                elif ch == "?":
                    parts.append("[^/]")
                else:
                    parts.append(re.escape(ch))
    parts.append("$")
    return re.compile("".join(parts), re.IGNORECASE)


def match_scoped_path_globs(rel_posix: str, globs: Sequence[str]) -> bool:
    """Return True when normalized workspace-relative `rel_posix` matches any validated glob in `globs`."""
    if not isinstance(rel_posix, str) or not rel_posix or rel_posix in (".", ".."):
        return False
    return any(_compile_scoped_glob_regex(pat).fullmatch(rel_posix) is not None for pat in globs)


@dataclass(frozen=True)
class ApprovalGrant:
    """
    Short-lived human approval for one exact tool call or a bounded scoped workspace-path lease.

    Exact grants (`scope_path_globs is None`) bind to the complete canonical JSON argument set.
    Scoped capability leases (`scope_path_globs is not None`) bind to the session, tool, server,
    operation method, path globs, `max_taint_level`, `max_uses`, and TTL.
    """

    grant_id: str
    session_id: str
    tool_name: str
    mcp_server: str | None
    arguments_json: str
    approved_by: str
    expires_at: datetime
    max_uses: int = 1
    mcp_method: str | None = None
    scope_path_globs: tuple[str, ...] | None = None
    max_taint_level: TaintLevel | None = None

    @property
    def is_scoped_lease(self) -> bool:
        return self.scope_path_globs is not None

    def is_valid(self, now: datetime | None = None) -> bool:
        check_time = now or utc_now()
        return check_time < self.expires_at

    def matches(
        self,
        request: ToolCallRequest,
        now: datetime | None = None,
        *,
        request_arguments_json: str | None = None,
    ) -> bool:
        if self.scope_path_globs is not None:
            return False
        if not self.is_valid(now):
            return False
        if request_arguments_json is not None:
            req_json = request_arguments_json
        else:
            try:
                req_json = canonical_json(request.arguments)
            except (TypeError, ValueError):
                return False
        return (
            self.session_id == request.session_id
            and self.tool_name == request.tool_name
            and self.mcp_server == request.mcp_server
            and effective_mcp_method(self.tool_name, self.mcp_method)
            == effective_mcp_method(request.tool_name, request.mcp_method)
            and self.arguments_json == req_json
        )

    def matches_scoped_lease(
        self,
        request: ToolCallRequest,
        *,
        resolved_rel_paths: Sequence[str],
        session_taint_level: TaintLevel,
        now: datetime | None = None,
    ) -> bool:
        if self.scope_path_globs is None or not self.is_valid(now):
            return False
        if (
            self.session_id != request.session_id
            or self.tool_name != request.tool_name
            or self.mcp_server != request.mcp_server
            or effective_mcp_method(self.tool_name, self.mcp_method)
            != effective_mcp_method(request.tool_name, request.mcp_method)
        ):
            return False
        if self.max_taint_level is not None and taint_level_rank(session_taint_level) > taint_level_rank(
            self.max_taint_level
        ):
            return False
        if not resolved_rel_paths:
            return False
        # Hidden files and directories are tool and agent configuration far more often than documents; a lease
        # never covers them, matching the workspace doc-write allowance (`is_non_executable_write_target`).
        if any(seg.startswith(".") for rel in resolved_rel_paths for seg in rel.split("/")):
            return False
        return all(match_scoped_path_globs(rel, self.scope_path_globs) for rel in resolved_rel_paths)


@dataclass(frozen=True)
class AuthorizationResult:
    """Deterministic output of Authorizer.authorize()."""

    decision: Decision
    risk_tier: RiskTier
    tainted: bool
    reasons: tuple[str, ...]
    audit_id: str
    policy_id: str | None = None
    grant_id: str | None = None
    taint_level: TaintLevel = TaintLevel.CLEAN
    budget_exceeded_reason: str | None = None
    budget_rule_id: str | None = None


MAX_LINE_BYTES = 4 * 1024 * 1024
DOWNSTREAM_TIMEOUT_SECONDS = 60.0
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-06-18", "2025-03-26", "2024-11-05")
DOWNSTREAM_ERROR = -32000
# MCP resources/read is authorized as a pseudo-tool of this name, with arguments {"uri": ...}.
RESOURCE_READ_TOOL = "resources/read"


class GatewayLocalError(dict):  # type: ignore[type-arg]
    """
    A JSON-RPC error the gateway generated itself because a downstream server never answered (timeout,
    closed pipe, HTTP/OAuth failure, refused input). Carries no server-written text, so it does not taint.

    Replies a server actually sent are parsed into plain `dict`s, so a server cannot make its own reply
    look like one of these, whatever fields it includes.
    """


def jsonrpc_error(req_id: Any, code: int, message: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    """Construct a JSON-RPC 2.0 error reply dict."""
    error_body: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error_body["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": error_body}


def local_downstream_error(req_id: Any, message: str) -> GatewayLocalError:
    """Construct a non-tainting gateway-authored JSON-RPC error reply."""
    return GatewayLocalError(jsonrpc_error(req_id, DOWNSTREAM_ERROR, message))
