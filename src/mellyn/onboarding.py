"""
Unified quarantined onboarding, inspection, capability-diff, TOML rendering, and CLI-only apply service.

Used by `mellyn.pin_gateway` (CLI `mellyn pin`) and Pass 7 read-only onboarding API routes.
Strict rules enforced here:
  - Spawning: `ServerReference` resolves only pre-configured `[[servers]]` entries from `mellyn.toml`;
    raw `ServerLaunchSpec` instances can be created only via CLI factory methods.
  - Apply writes: `apply_proposal` is intended for CLI entrypoints only, refuses symlinks/junctions, and
    fails closed if `approve_safe` is requested while security warnings exist.
  - Stdlib + internal `mellyn.*` only (Airlock Pydantic helpers are imported lazily only when
    `target_format == "airlock"` so bare-stdlib Gateway environments stay dependency-free).
  - Zero explicit `Any`.
"""

from __future__ import annotations

import difflib
import json
import math
import re
import shlex
import subprocess
import sys
import threading
import time
import tomllib
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, TextIO

from mellyn.core.agbom import (
    ToolDiffEntry,
    build_tool_diffs,
    compute_instructions_pin,
    compute_tool_definition_pin,
    detect_catalog_security_warnings,
    format_capability_diff,
    has_security_warnings,
    inspect_tool_onboarding,
    walk_unicode_anomalies,
)
from mellyn.core.audit_storage import is_link_or_junction, write_atomic_text
from mellyn.core.normalize import JsonObject, JsonValue, as_json_object, has_invisible_unicode, sha256_exact
from mellyn.egress_proxy import validate_egress_domain
from mellyn.gateway_config import SERVER_NAME, ServerSpec
from mellyn.gateway_protocol import compute_tools_hash, fetch_tools_strict, initialize_downstream
from mellyn.http_downstream import StreamableHttpDownstream
from mellyn.legacy_env import LEGACY_ENV_PREFIX
from mellyn.oauth_client import OAuthClientConfig
from mellyn.policy import SMB_SERVER_PRESETS, validate_argv
from mellyn.policy_loader import MAX_POLICY_BYTES, PolicyLoadError
from mellyn.safe_http import OAuthError, validate_outbound_url
from mellyn.scanner import invisible_unicode_tools
from mellyn.transport.env import build_minimal_subprocess_env, is_forbidden_env_name, parse_allow_env_keys
from mellyn.unified_config import load_unified_config, parse_unified_dict

DEFAULT_ONBOARDING_TIMEOUT_SECONDS = 15.0

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BARE_TOML_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SENSITIVE_ENV_PREFIXES: tuple[str, ...] = ("MELLYN_", LEGACY_ENV_PREFIX)

_SERVER_KEY_ORDER: tuple[str, ...] = (
    "name",
    "transport",
    "preset",
    "trusted",
    "workspace",
    "command",
    "url",
    "pass_env",
    "tools_sha256",
    "instructions_sha256",
)
_OAUTH_KEY_ORDER: tuple[str, ...] = (
    "flow",
    "allowed_authorization_servers",
    "client_id",
    "client_id_env",
    "client_secret_env",
    "bearer_token_env",
    "scopes",
    "resource",
    "token_endpoint",
    "authorization_endpoint",
    "token_cache_path",
)

# Serializes onboarding inspections when callers request single-flight execution (e.g., HTTP API routes).
_INSPECTION_LOCK = threading.Lock()


class OnboardingError(RuntimeError):
    """Raised fail-closed when onboarding inspection, rendering, or writing fails."""


def build_quarantine_env(
    allowed_env_keys: Sequence[str] = (),
    *,
    explicit_env_overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """
    Build an explicit minimal environment for quarantined onboarding inspection.

    Copies only the minimal OS defaults (`PATH`, locale, temp directory, ...) plus explicitly allowed variable
    names, rejecting empty/malformed names and refusing any `MELLYN_*`, retired-prefix, or code-injection
    environment variables. This is narrower than the runtime gateway's `DEFAULT_DOWNSTREAM_ENV_ALLOWLIST`:
    `HOME`, proxy, and CA-bundle variables are not included.
    Optional `explicit_env_overrides` inject caller-supplied values only for explicitly validated keys.
    """
    extra_keys: list[str] = []
    for raw_entry in allowed_env_keys:
        if not isinstance(raw_entry, str):
            raise OnboardingError("Allowed environment variable names must be strings.")
        for part in raw_entry.split(","):
            key = part.strip()
            if not key or not _ENV_KEY_RE.fullmatch(key):
                raise OnboardingError(f"Invalid environment variable name '{key}' in --allow-env.")
            if key.upper().startswith(_SENSITIVE_ENV_PREFIXES):
                raise OnboardingError(f"Refusing sensitive Mellyn variable '{key}' in --allow-env.")
            if is_forbidden_env_name(key):
                raise OnboardingError(f"Refusing restricted environment variable '{key}' in --allow-env.")
            extra_keys.append(key)

    validated_overrides: dict[str, str] = {}
    if explicit_env_overrides:
        for raw_key, raw_val in explicit_env_overrides.items():
            if not isinstance(raw_key, str) or not _ENV_KEY_RE.fullmatch(raw_key):
                raise OnboardingError(f"Invalid environment variable name '{raw_key}' in env override.")
            if raw_key.upper().startswith(_SENSITIVE_ENV_PREFIXES):
                raise OnboardingError(f"Refusing sensitive Mellyn variable '{raw_key}' in env override.")
            if is_forbidden_env_name(raw_key):
                raise OnboardingError(f"Refusing restricted environment variable '{raw_key}' in env override.")
            if not isinstance(raw_val, str) or "\x00" in raw_val:
                raise OnboardingError(f"Invalid override value for '{raw_key}'.")
            validated_overrides[raw_key] = raw_val

    # Merge onto the OS defaults: a bare `extra_keys` list (even an empty one) would replace them and drop `PATH`.
    allowed_keys = parse_allow_env_keys(",".join(extra_keys))
    env = build_minimal_subprocess_env(allowed_keys=allowed_keys, extra_env={"PYTHONUTF8": "1"})
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env.update(validated_overrides)
    return env


@dataclass(frozen=True)
class ServerReference:
    """Reference to a pre-configured `[[servers]]` entry inside `config_path` (safe for HTTP callers)."""

    config_path: Path
    server_name: str
    timeout_seconds: float = DEFAULT_ONBOARDING_TIMEOUT_SECONDS
    cwd: Path | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.server_name, str) or not SERVER_NAME.fullmatch(self.server_name):
            raise OnboardingError(f"Server name '{self.server_name}' must use lowercase letters, digits, and hyphens.")
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise OnboardingError("timeout_seconds must be a finite positive number.")


@dataclass(frozen=True)
class ServerLaunchSpec:
    """
    CLI-only onboarding launch specification.

    Direct construction fails closed; only CLI factory methods (`from_cli_stdio`, `from_cli_remote`)
    set `_cli_origin=True`.
    """

    server_name: str
    transport: Literal["stdio", "streamable-http"]
    command: tuple[str, ...] = ()
    url: str | None = None
    oauth: OAuthClientConfig | None = None
    preset: str | None = None
    trusted: bool | None = None
    workspace: bool = False
    allowed_env_keys: tuple[str, ...] = ()
    explicit_env_overrides: tuple[tuple[str, str], ...] = ()
    allowed_domains: frozenset[str] | None = None
    cwd: Path | None = None
    timeout_seconds: float = DEFAULT_ONBOARDING_TIMEOUT_SECONDS
    allow_loopback_http: bool = False
    _cli_origin: bool = field(default=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self._cli_origin:
            raise OnboardingError(
                "ServerLaunchSpec may only be built by CLI entrypoints via from_cli_stdio() / from_cli_remote()."
            )

    @classmethod
    def from_cli_stdio(
        cls,
        server_name: str,
        command: Sequence[str],
        *,
        preset: str | None = None,
        trusted: bool | None = None,
        workspace: bool = False,
        allowed_env_keys: Sequence[str] = (),
        explicit_env_overrides: Sequence[tuple[str, str]] = (),
        cwd: Path | None = None,
        timeout_seconds: float = DEFAULT_ONBOARDING_TIMEOUT_SECONDS,
    ) -> ServerLaunchSpec:
        """Build a quarantined stdio launch specification from validated CLI arguments."""
        return cls(
            server_name=server_name,
            transport="stdio",
            command=tuple(command),
            preset=preset,
            trusted=trusted,
            workspace=workspace,
            allowed_env_keys=tuple(allowed_env_keys),
            explicit_env_overrides=tuple(explicit_env_overrides),
            cwd=cwd,
            timeout_seconds=timeout_seconds,
            _cli_origin=True,
        )

    @classmethod
    def from_cli_remote(
        cls,
        server_name: str,
        url: str,
        *,
        preset: str | None = None,
        trusted: bool | None = None,
        workspace: bool = False,
        oauth: OAuthClientConfig | None = None,
        allowed_domains: frozenset[str] | None = None,
        timeout_seconds: float = DEFAULT_ONBOARDING_TIMEOUT_SECONDS,
        allow_loopback_http: bool = False,
    ) -> ServerLaunchSpec:
        """Build a quarantined Streamable HTTP launch specification from validated CLI arguments."""
        return cls(
            server_name=server_name,
            transport="streamable-http",
            url=url,
            preset=preset,
            trusted=trusted,
            workspace=workspace,
            oauth=oauth,
            allowed_domains=allowed_domains,
            timeout_seconds=timeout_seconds,
            allow_loopback_http=allow_loopback_http,
            _cli_origin=True,
        )


@dataclass(frozen=True)
class OnboardingProposal:
    """Structured JSON-serializable inspection report and onboarding proposal for an MCP server."""

    server_name: str
    transport: Literal["stdio", "streamable-http"]
    command: tuple[str, ...] = ()
    url: str | None = None
    oauth: OAuthClientConfig | None = None
    preset: str | None = None
    trusted: bool = False
    workspace: bool = False
    paginated: bool = False
    tools: tuple[JsonObject, ...] = ()
    tool_pins: Mapping[str, str] = field(default_factory=dict)
    tools_sha256: str = ""
    manifest_sha256: str = ""
    instructions_sha256: str | None = None
    tool_diffs: tuple[ToolDiffEntry, ...] = ()
    warnings: tuple[str, ...] = ()
    suspicious_tools: tuple[str, ...] = ()
    approve_safe_eligible: bool = False
    capability_diff_text: str = ""
    existing_pins: Mapping[str, str] = field(default_factory=dict)
    pass_env: tuple[str, ...] = ()

    def to_dict(self) -> JsonObject:
        """Serialize the proposal to strict JSON-safe primitives (omitting any env or secret material)."""
        tool_pins_obj: JsonObject = dict(self.tool_pins.items())
        existing_pins_obj: JsonObject = dict(self.existing_pins.items())
        return {
            "server_name": self.server_name,
            "transport": self.transport,
            "command": list(self.command),
            "url": self.url,
            "preset": self.preset,
            "trusted": self.trusted,
            "workspace": self.workspace,
            "pass_env": list(self.pass_env),
            "paginated": self.paginated,
            "tools_count": len(self.tools),
            "tools": [dict(t) for t in self.tools],
            "tool_pins": tool_pins_obj,
            "tools_sha256": self.tools_sha256,
            "manifest_sha256": self.manifest_sha256,
            "instructions_sha256": self.instructions_sha256,
            "tool_diffs": [entry.to_dict() for entry in self.tool_diffs],
            "warnings": list(self.warnings),
            "suspicious_tools": list(self.suspicious_tools),
            "approve_safe_eligible": self.approve_safe_eligible,
            "capability_diff_text": self.capability_diff_text,
            "existing_pins": existing_pins_obj,
        }


@dataclass(frozen=True)
class OnboardingRenderOptions:
    """Operator selections controlling rendered `mellyn.toml` (Gateway v2) or Airlock TOML output."""

    target_format: Literal["gateway", "airlock"] = "gateway"
    approve_safe: bool = False
    config_path: Path | None = None
    existing_toml_text: str | None = None
    policy_id: str = "pinned-server"
    max_payload_bytes: int = 65_536
    workspace_roots: tuple[str, ...] = ()
    workspace_mcp_server: bool | None = None
    allowed_egress_domains: tuple[str, ...] = ()
    unpinned_tool_policy: Literal["filter", "deny", "aad_fire"] | None = None
    tool_risk_overrides: Mapping[str, Literal["low", "medium", "high"]] = field(default_factory=dict)
    tool_allow_overrides: Mapping[str, bool] = field(default_factory=dict)
    pin_instructions: bool = False


@dataclass(frozen=True)
class RenderedOnboardingProposal:
    """Candidate policy TOML, unified diff, and exact equivalent CLI command produced by `render_proposal`."""

    target_format: Literal["gateway", "airlock"]
    toml_text: str
    unified_diff: str
    cli_command: str
    in_place_spliced: bool = False
    original_text: str | None = None

    def to_dict(self) -> JsonObject:
        """Serialize rendered artifacts for API preview responses."""
        return {
            "target_format": self.target_format,
            "toml_text": self.toml_text,
            "unified_diff": self.unified_diff,
            "cli_command": self.cli_command,
            "in_place_spliced": self.in_place_spliced,
        }


@dataclass(frozen=True)
class _ResolvedInspectTarget:
    server_name: str
    transport: Literal["stdio", "streamable-http"]
    command: tuple[str, ...]
    url: str | None
    oauth: OAuthClientConfig | None
    preset: str | None
    trusted: bool
    workspace: bool
    allowed_env_keys: tuple[str, ...]
    explicit_env_overrides: tuple[tuple[str, str], ...]
    allowed_domains: frozenset[str] | None
    cwd: Path | None
    timeout_seconds: float
    allow_loopback_http: bool
    existing_pins: dict[str, str]


def _validate_target_basics(
    name: str, *, preset: str | None, trusted: bool | None, timeout_seconds: float
) -> tuple[str | None, bool]:
    if not isinstance(name, str) or not SERVER_NAME.fullmatch(name):
        raise OnboardingError(f"Server name '{name}' must use lowercase letters, digits, and single hyphens.")
    clean_preset: str | None = None
    if preset is not None:
        clean_preset = preset.strip().lower()
        if clean_preset not in SMB_SERVER_PRESETS:
            known = ", ".join(sorted(SMB_SERVER_PRESETS))
            raise OnboardingError(f"Unknown preset '{preset}'. Known presets: {known}.")
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise OnboardingError("timeout_seconds must be a finite positive number.")
    effective_trusted = (
        trusted
        if trusted is not None
        else (SMB_SERVER_PRESETS[clean_preset].trusted if clean_preset is not None else False)
    )
    return clean_preset, effective_trusted


def _resolve_server_reference(ref: ServerReference) -> _ResolvedInspectTarget:
    cfg_path = ref.config_path
    try:
        if is_link_or_junction(cfg_path) or is_link_or_junction(cfg_path.parent):
            raise OnboardingError(f"Refusing symlink or junction config path '{cfg_path}'.")
        if not cfg_path.is_file():
            raise OnboardingError(f"Config path does not exist: '{cfg_path}'.")
        cfg = load_unified_config(cfg_path)
    except (PolicyLoadError, OSError, ValueError) as exc:
        raise OnboardingError(f"Cannot load unified config '{cfg_path}': {exc}") from exc

    matched: ServerSpec | None = None
    for spec in cfg.gateway.servers:
        if spec.name == ref.server_name:
            matched = spec
            break
    if matched is None:
        raise OnboardingError(f"Server '{ref.server_name}' is not configured in '{cfg_path}'.")

    preset = cfg.policy.server_presets.get(matched.name)
    trusted = matched.name in cfg.policy.trusted_mcp_servers
    workspace = matched.name in cfg.policy.workspace_mcp_servers
    existing_pins = dict(cfg.policy.pinned_per_tool_hashes.get(matched.name, {}))
    allowed_domains: frozenset[str] | None = None
    if matched.transport == "streamable-http":
        combined = cfg.policy.allowed_egress_domains | cfg.gateway_egress_domains
        if combined:
            allowed_domains = combined

    return _ResolvedInspectTarget(
        server_name=matched.name,
        transport=matched.transport,
        command=matched.command,
        url=matched.url,
        oauth=matched.oauth,
        preset=preset,
        trusted=trusted,
        workspace=workspace,
        allowed_env_keys=matched.pass_env,
        explicit_env_overrides=(),
        allowed_domains=allowed_domains,
        cwd=ref.cwd,
        timeout_seconds=ref.timeout_seconds,
        allow_loopback_http=False,
        existing_pins=existing_pins,
    )


def _resolve_target(target: ServerReference | ServerLaunchSpec) -> _ResolvedInspectTarget:
    if isinstance(target, ServerReference):
        return _resolve_server_reference(target)
    if not isinstance(target, ServerLaunchSpec):
        raise OnboardingError("Target must be a ServerReference or ServerLaunchSpec.")
    clean_preset, effective_trusted = _validate_target_basics(
        target.server_name,
        preset=target.preset,
        trusted=target.trusted,
        timeout_seconds=target.timeout_seconds,
    )
    return _ResolvedInspectTarget(
        server_name=target.server_name,
        transport=target.transport,
        command=target.command,
        url=target.url,
        oauth=target.oauth,
        preset=clean_preset,
        trusted=effective_trusted,
        workspace=target.workspace,
        allowed_env_keys=target.allowed_env_keys,
        explicit_env_overrides=target.explicit_env_overrides,
        allowed_domains=target.allowed_domains,
        cwd=target.cwd,
        timeout_seconds=target.timeout_seconds,
        allow_loopback_http=target.allow_loopback_http,
        existing_pins={},
    )


def _scan_onboarding_warnings(
    raw_tools: Sequence[JsonObject],
    *,
    instructions: Sequence[tuple[str, str]] = (),
) -> tuple[str, ...]:
    warnings: list[str] = []
    seen: set[str] = set()

    def _add(msg: str) -> None:
        if msg not in seen:
            seen.add(msg)
            warnings.append(msg)

    for idx, entry in enumerate(raw_tools):
        raw_name = entry.get("name")
        label = raw_name if isinstance(raw_name, str) and raw_name else f"index_{idx}"
        for warn in walk_unicode_anomalies(entry, tool_label=label, path="definition"):
            _add(warn)
    for warn in detect_catalog_security_warnings(raw_tools, instructions=instructions):
        _add(warn)
    return tuple(warnings)


def _run_quarantined_inspection(
    resolved: _ResolvedInspectTarget,
    *,
    existing_pins: Mapping[str, str] | None,
) -> OnboardingProposal:
    from mellyn.stdio_downstream import StdioDownstream

    server: StdioDownstream | StreamableHttpDownstream
    clean_url: str | None = None
    allowed_env_names: tuple[str, ...] = ()
    if resolved.transport == "stdio":
        if not resolved.command:
            raise OnboardingError("Downstream MCP server command must not be empty.")
        argv_list = list(resolved.command)
        argv_ok, argv_reason = validate_argv({"argv": argv_list})
        if not argv_ok:
            raise OnboardingError(f"Server '{resolved.server_name}' command rejected: {argv_reason}")
        pin_env = build_quarantine_env(
            resolved.allowed_env_keys,
            explicit_env_overrides=dict(resolved.explicit_env_overrides) if resolved.explicit_env_overrides else None,
        )
        effective_cwd: Path | None = None
        if resolved.cwd is not None:
            if resolved.cwd.is_symlink() or not resolved.cwd.is_dir():
                raise OnboardingError(f"Working directory '{resolved.cwd}' does not exist or is a symlink.")
            effective_cwd = resolved.cwd.resolve()
        allowed_env_names = tuple(
            dict.fromkeys(k.strip() for raw in resolved.allowed_env_keys for k in raw.split(",") if k.strip())
        )
        pass_env_names = tuple(
            dict.fromkeys(
                [
                    *allowed_env_names,
                    *(k for k, _ in resolved.explicit_env_overrides),
                ]
            )
        )
        try:
            server = StdioDownstream(
                resolved.server_name,
                argv_list,
                cwd=effective_cwd,
                env=pin_env,
                pass_env=pass_env_names,
                stderr=subprocess.DEVNULL,
            )
        except (OSError, ValueError) as exc:
            raise OnboardingError(f"Failed to start MCP server '{resolved.server_name}': {exc}") from exc
    else:
        if not resolved.url:
            raise OnboardingError(f"Remote MCP server '{resolved.server_name}' requires a URL.")
        try:
            clean_url = validate_outbound_url(
                resolved.url,
                allowed_domains=resolved.allowed_domains,
                allow_loopback_http=resolved.allow_loopback_http,
            )
            server = StreamableHttpDownstream(
                resolved.server_name,
                clean_url,
                oauth_config=resolved.oauth,
                allowed_domains=resolved.allowed_domains,
                _allow_loopback_http=resolved.allow_loopback_http,
            )
        except (OSError, ValueError, OAuthError) as exc:
            raise OnboardingError(
                f"Remote MCP server '{resolved.server_name}' URL or OAuth config rejected: {exc}"
            ) from exc

    init_instructions: list[str] = []
    list_instructions: list[str] = []
    pages_out: list[int] = []
    deadline = time.monotonic() + resolved.timeout_seconds
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise OnboardingError(f"Timed out before initializing server '{resolved.server_name}'.")
        try:
            initialize_downstream(server, timeout=remaining, out_instructions=init_instructions)
        except (RuntimeError, TimeoutError, ValueError, OSError) as exc:
            raise OnboardingError(f"MCP initialize failed for '{resolved.server_name}': {exc}") from exc

        ok, tools, err = fetch_tools_strict(
            server,
            deadline=deadline,
            label_prefix="Server",
            include_error_detail=True,
            out_instructions=list_instructions,
            out_pages=pages_out,
        )
        if not ok:
            raise OnboardingError(err)
    finally:
        try:
            server.kill_now()
        finally:
            server.close()

    try:
        raw_objs: tuple[JsonObject, ...] = tuple(as_json_object(tool) for tool in tools)
        tools_sha256 = compute_tools_hash(tools)
        manifest_sha256 = sha256_exact(list(raw_objs))
        tool_pins = {str(obj["name"]): compute_tool_definition_pin(obj) for obj in raw_objs}
    except (TypeError, ValueError) as exc:
        raise OnboardingError(
            f"Tool definitions from '{resolved.server_name}' could not be canonically hashed: {exc}"
        ) from exc

    for instr_text in (*init_instructions, *list_instructions):
        if has_invisible_unicode(instr_text):
            raise OnboardingError(
                f"Server '{resolved.server_name}' instructions contain invisible Unicode format/tag characters "
                "(potential pre-poisoned server); refusing to pin."
            )

    invisible = invisible_unicode_tools(tools)
    if invisible:
        raise OnboardingError(
            f"Tool definition(s) {', '.join(invisible)} from '{resolved.server_name}' contain invisible Unicode "
            "format/tag characters (potential pre-poisoned server); refusing to pin."
        )

    labeled_instructions: list[tuple[str, str]] = [
        *[("initialize instructions", s) for s in init_instructions],
        *[("tools/list instructions", s) for s in list_instructions],
    ]
    warnings = _scan_onboarding_warnings(raw_objs, instructions=labeled_instructions)
    eff_existing = dict(resolved.existing_pins if existing_pins is None else existing_pins)
    diffs = build_tool_diffs(raw_objs, existing_pins=eff_existing or None)
    suspicious_tools = tuple(
        dict.fromkeys(
            entry.name for entry in diffs if entry.status != "REMOVED" and has_security_warnings(entry.warnings)
        )
    )
    instr_pin = compute_instructions_pin(init_instructions[0]) if init_instructions else None
    approve_safe_eligible = (not suspicious_tools) and (not has_security_warnings(warnings))
    diff_text = format_capability_diff(
        raw_objs,
        server_name=resolved.server_name,
        existing_pins=eff_existing or None,
        instructions=init_instructions[0] if init_instructions else None,
    )

    return OnboardingProposal(
        server_name=resolved.server_name,
        transport=resolved.transport,
        command=resolved.command,
        url=clean_url if resolved.transport == "streamable-http" else None,
        oauth=resolved.oauth if resolved.transport == "streamable-http" else None,
        preset=resolved.preset,
        trusted=resolved.trusted,
        workspace=resolved.workspace,
        paginated=bool(pages_out and pages_out[0] > 1),
        tools=raw_objs,
        tool_pins=tool_pins,
        tools_sha256=tools_sha256,
        manifest_sha256=manifest_sha256,
        instructions_sha256=instr_pin,
        tool_diffs=diffs,
        warnings=warnings,
        suspicious_tools=suspicious_tools,
        approve_safe_eligible=approve_safe_eligible,
        capability_diff_text=diff_text,
        existing_pins=eff_existing,
        pass_env=allowed_env_names if resolved.transport == "stdio" else (),
    )


def inspect_server(
    target: ServerReference | ServerLaunchSpec,
    *,
    existing_pins: Mapping[str, str] | None = None,
    serialize: bool = False,
    non_blocking: bool = False,
) -> OnboardingProposal:
    """
    Inspect an MCP server inside an isolated quarantine and return an `OnboardingProposal`.

    When `serialize=True` (or `non_blocking=True`), acquires `_INSPECTION_LOCK`; with
    `non_blocking=True`, immediately raises `OnboardingError` if another inspection is active.
    """
    resolved = _resolve_target(target)
    if not serialize and not non_blocking:
        return _run_quarantined_inspection(resolved, existing_pins=existing_pins)

    acquired = _INSPECTION_LOCK.acquire(blocking=not non_blocking)
    if not acquired:
        raise OnboardingError("Another onboarding inspection is already in progress.")
    try:
        return _run_quarantined_inspection(resolved, existing_pins=existing_pins)
    finally:
        _INSPECTION_LOCK.release()


def _toml_key(key: str) -> str:
    return key if _BARE_TOML_KEY_RE.fullmatch(key) else json.dumps(key, ensure_ascii=False)


def _toml_value(val: JsonValue) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        if not math.isfinite(val):
            raise OnboardingError("Non-finite float values cannot be serialized to TOML.")
        return repr(val)
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, list):
        return "[" + ", ".join(_toml_value(item) for item in val) + "]"
    raise OnboardingError(f"Unsupported TOML value type: {type(val).__name__}")


def oauth_to_dict(oauth: OAuthClientConfig) -> JsonObject:
    """Convert an `OAuthClientConfig` to a TOML/JSON-ready dict (env-var names only, never raw secrets)."""
    out: JsonObject = {"flow": oauth.flow}
    if oauth.allowed_authorization_servers:
        out["allowed_authorization_servers"] = list(oauth.allowed_authorization_servers)
    for attr in (
        "client_id",
        "client_id_env",
        "client_secret_env",
        "bearer_token_env",
        "resource",
        "token_endpoint",
        "authorization_endpoint",
    ):
        val = getattr(oauth, attr)
        if isinstance(val, str):
            out[attr] = val
    if oauth.scopes:
        out["scopes"] = list(oauth.scopes)
    if oauth.token_cache_path is not None:
        out["token_cache_path"] = str(oauth.token_cache_path)
    return out


def server_entry_to_dict(
    *,
    server_name: str,
    transport: Literal["stdio", "streamable-http"],
    command: Sequence[str],
    url: str | None,
    oauth: OAuthClientConfig | None,
    preset: str | None,
    trusted: bool,
    tools_sha256: str,
    tool_pins: Mapping[str, str],
    instructions_sha256: str | None = None,
    workspace: bool = False,
    pass_env: Sequence[str] = (),
) -> JsonObject:
    """Build a canonical `[[servers]]` dictionary for TOML rendering."""
    entry: JsonObject = {
        "name": server_name,
        "transport": transport,
    }
    if preset is not None:
        entry["preset"] = preset
    entry["trusted"] = trusted
    if workspace:
        entry["workspace"] = True
    if transport == "streamable-http":
        if url is None:
            raise OnboardingError("Remote server pin result requires 'url'.")
        entry["url"] = url
        if oauth is not None:
            entry["oauth"] = oauth_to_dict(oauth)
    else:
        entry["command"] = list(command)
        if pass_env:
            entry["pass_env"] = list(pass_env)
    entry["tools_sha256"] = tools_sha256
    if instructions_sha256:
        entry["instructions_sha256"] = instructions_sha256
    if tool_pins:
        entry["tool_pins"] = dict(tool_pins.items())
    return entry


def _emit_ordered_kv(
    lines: list[str],
    data: Mapping[str, JsonValue],
    preferred_order: Sequence[str] = (),
    *,
    include_rest: bool = True,
    skip: Collection[str] = (),
) -> None:
    emitted: set[str] = set(skip)
    for key in preferred_order:
        if key in data and key not in emitted:
            lines.append(f"{_toml_key(key)} = {_toml_value(data[key])}")
            emitted.add(key)
    if include_rest:
        for key in sorted(data):
            if key not in emitted:
                lines.append(f"{_toml_key(key)} = {_toml_value(data[key])}")


def _emit_flat_table(
    lines: list[str], header: str, data: Mapping[str, JsonValue], preferred_order: Sequence[str] = ()
) -> None:
    lines.append(f"[{header}]")
    _emit_ordered_kv(lines, data, preferred_order)
    lines.append("")


def emit_server_block(lines: list[str], srv: Mapping[str, JsonValue]) -> None:
    """Append a formatted `[[servers]]` TOML block (and optional `.oauth`/`.tool_pins` subtables)."""
    lines.append("[[servers]]")
    _emit_ordered_kv(lines, srv, _SERVER_KEY_ORDER, skip=("oauth", "tool_pins"))
    lines.append("")
    oauth_val = srv.get("oauth")
    if isinstance(oauth_val, Mapping):
        _emit_flat_table(lines, "servers.oauth", oauth_val, _OAUTH_KEY_ORDER)
    pins_val = srv.get("tool_pins")
    if isinstance(pins_val, Mapping) and pins_val:
        _emit_flat_table(lines, "servers.tool_pins", pins_val)


def _serialize_policy_section(lines: list[str], policy: Mapping[str, JsonValue]) -> None:
    preferred = (
        "protected_paths",
        "untrusted_content_tools",
        "injection_escalate_threshold",
        "injection_deny_threshold",
        "deny_on_dlp_secret",
        "unpinned_tool_policy",
        "allow_workspace_tainted_doc_writes",
        "max_tool_calls_per_session",
        "burst_window_seconds",
        "max_calls_per_burst_window",
    )
    lines.append("[policy]")
    _emit_ordered_kv(lines, policy, preferred, include_rest=False)
    lines.append("")

    max_calls_per_tool = policy.get("max_calls_per_tool")
    if isinstance(max_calls_per_tool, Mapping) and max_calls_per_tool:
        _emit_flat_table(lines, "policy.max_calls_per_tool", max_calls_per_tool)

    risk_tiers = policy.get("tool_risk_tiers")
    if isinstance(risk_tiers, Mapping) and risk_tiers:
        _emit_flat_table(lines, "policy.tool_risk_tiers", risk_tiers)

    capabilities = policy.get("tool_capabilities")
    if isinstance(capabilities, Mapping):
        for cap_key in sorted(capabilities):
            cap_val = capabilities[cap_key]
            if isinstance(cap_val, Mapping):
                cap_header = f"policy.tool_capabilities.{_toml_key(cap_key)}"
                lines.append(f"[{cap_header}]")
                _emit_ordered_kv(lines, cap_val, skip=("arg_regex_rules", "arg_deny_regex_rules"))
                lines.append("")
                for sub_key in ("arg_regex_rules", "arg_deny_regex_rules"):
                    sub_val = cap_val.get(sub_key)
                    if isinstance(sub_val, Mapping) and sub_val:
                        _emit_flat_table(lines, f"{cap_header}.{sub_key}", sub_val)

    scoped_rules = policy.get("scoped_rules")
    if isinstance(scoped_rules, list):
        rule_order = ("rule_id", "tool_name", "mcp_server", "effect", "programs", "allow_when_tainted", "description")
        for rule in scoped_rules:
            if not isinstance(rule, Mapping):
                continue
            lines.append("[[policy.scoped_rules]]")
            _emit_ordered_kv(lines, rule, rule_order, include_rest=False)
            lines.append("")
            arg_equals = rule.get("arg_equals")
            if isinstance(arg_equals, Mapping) and arg_equals:
                _emit_flat_table(lines, "policy.scoped_rules.arg_equals", arg_equals)


def serialize_unified_toml(data: Mapping[str, JsonValue]) -> str:
    """Deterministically serialize a `schema_version = 2` `mellyn.toml` dictionary."""
    raw_version = data["schema_version"]
    if not isinstance(raw_version, int) or isinstance(raw_version, bool):
        raise OnboardingError("Unified config 'schema_version' must be an integer.")
    lines = [
        "# Mellyn Security — Unified Configuration (schema_version = 2)",
        "",
        f"schema_version = {raw_version}",
        "",
    ]

    runtime_val = data.get("runtime")
    if isinstance(runtime_val, Mapping):
        _emit_flat_table(
            lines,
            "runtime",
            runtime_val,
            ("mode", "allow_observe_mode", "state_db", "audit_log", "session_id", "max_payload_bytes"),
        )
    egress_val = data.get("egress")
    if isinstance(egress_val, Mapping):
        _emit_flat_table(lines, "egress", egress_val, ("allowed_domains", "auto_sync_squid"))
    scanner_val = data.get("scanner")
    if isinstance(scanner_val, Mapping):
        _emit_flat_table(
            lines,
            "scanner",
            scanner_val,
            ("canary_tokens", "block_known_secrets", "aad_kill_on_leak", "blocked_patterns"),
        )
    policy_val = data.get("policy")
    if isinstance(policy_val, Mapping):
        _serialize_policy_section(lines, policy_val)

    servers = data.get("servers", [])
    if isinstance(servers, list):
        for srv in servers:
            if isinstance(srv, Mapping):
                emit_server_block(lines, srv)

    return "\n".join(lines).rstrip() + "\n"


def splice_server_block(text: str, server_name: str, block: str) -> str:
    """
    Replace the `[[servers]]` block named `server_name` with `block`, or append `block`, leaving all other text as is.

    A block runs from its header to the next table header. Comment and blank lines at its end are kept, since they
    usually introduce the next section.
    """
    lines = text.split("\n")
    headers = [i for i, line in enumerate(lines) if line.lstrip().startswith("[")]
    block_lines = block.rstrip("\n").split("\n")
    for position, start in enumerate(headers):
        if lines[start].strip() != "[[servers]]":
            continue
        end = len(lines)
        for next_hdr in headers[position + 1 :]:
            stripped_hdr = lines[next_hdr].strip()
            if stripped_hdr.startswith("[servers.") and not stripped_hdr.startswith("[["):
                continue
            end = next_hdr
            break
        try:
            parsed = tomllib.loads("\n".join(lines[start:end]))
        except tomllib.TOMLDecodeError:
            continue
        entries = parsed.get("servers")
        if not (isinstance(entries, list) and entries and entries[0].get("name") == server_name):
            continue
        body_end = end
        while body_end > start + 1 and (
            not lines[body_end - 1].strip() or lines[body_end - 1].lstrip().startswith("#")
        ):
            body_end -= 1
        return "\n".join([*lines[:start], *block_lines, *lines[body_end:end], *lines[end:]])
    return text.rstrip("\n") + "\n\n" + "\n".join(block_lines) + "\n"


def derive_safe_policy_entries(
    *,
    server_name: str,
    preset: str | None,
    tools: Sequence[JsonObject],
    warnings: Sequence[str],
) -> tuple[dict[str, str], dict[str, JsonObject]]:
    """
    Fail closed if any `SECURITY WARNING:` exists; otherwise infer conservative LOW/MEDIUM policy
    mappings for safe read-only and path-guarded workspace-write tools not already provided by `preset`.
    """
    if has_security_warnings(warnings):
        raise OnboardingError("Refusing --approve-safe because tool definitions triggered security warnings.")
    preset_tools: set[str] = set(SMB_SERVER_PRESETS[preset].default_tool_risk_tiers) if preset is not None else set()
    risk_tiers: dict[str, str] = {}
    capabilities: dict[str, JsonObject] = {}
    for raw_tool in tools:
        summary = inspect_tool_onboarding(raw_tool)
        if not summary.name or summary.name in preset_tools or not summary.auto_approvable:
            continue
        key = f"{server_name}/{summary.name}"
        if summary.inferred_kind == "read_only":
            risk_tiers[key] = "low"
            confined = summary.confined_arg_names
            if confined:
                schema = raw_tool.get("inputSchema")
                raw_required = schema.get("required") if isinstance(schema, dict) else None
                required_args = (
                    {arg for arg in raw_required if isinstance(arg, str)} if isinstance(raw_required, list) else set()
                )
                list_args: list[JsonValue] = [a for a in confined if a.lower() == "paths"]
                single_args = [a for a in confined if a.lower() != "paths"]
                req_single_args: list[JsonValue] = [a for a in single_args if a in required_args]
                opt_single_args: list[JsonValue] = [a for a in single_args if a not in required_args]
                cap: JsonObject = {}
                if req_single_args:
                    cap["path_read_args"] = req_single_args
                if opt_single_args:
                    cap["optional_path_read_args"] = opt_single_args
                if list_args:
                    cap["path_read_list_args"] = list_args
                capabilities[key] = cap
            else:
                capabilities[key] = {"pure": True}
        elif summary.inferred_kind == "workspace_write" and summary.path_arg_names:
            risk_tiers[key] = "medium"
            capabilities[key] = {"path_write_args": list(summary.path_arg_names)}
    return risk_tiers, capabilities


def build_starter_unified_dict(
    *,
    server_entry: JsonObject,
    server_name: str,
    preset: str | None,
    tools: Sequence[JsonObject],
    warnings: Sequence[str],
    approve_safe: bool = False,
) -> JsonObject:
    """Construct a starter `schema_version = 2` unified dictionary from server metadata."""
    domains: list[JsonValue] = []
    if preset is not None:
        for dom in SMB_SERVER_PRESETS[preset].egress_domains:
            norm = validate_egress_domain(dom)
            if norm not in domains:
                domains.append(norm)
    policy_sec: JsonObject = {
        "protected_paths": [],
        "injection_escalate_threshold": 0.70,
        "injection_deny_threshold": 0.90,
        "deny_on_dlp_secret": True,
    }
    if approve_safe:
        safe_tiers, safe_caps = derive_safe_policy_entries(
            server_name=server_name,
            preset=preset,
            tools=tools,
            warnings=warnings,
        )
        if safe_tiers:
            tiers_obj: JsonObject = dict(safe_tiers.items())
            policy_sec["tool_risk_tiers"] = tiers_obj
        if safe_caps:
            caps_obj: JsonObject = dict(safe_caps.items())
            policy_sec["tool_capabilities"] = caps_obj
    return {
        "schema_version": 2,
        "runtime": {
            "mode": "enforce",
            "allow_observe_mode": False,
        },
        "egress": {
            "allowed_domains": domains,
            "auto_sync_squid": True,
        },
        "scanner": {
            "canary_tokens": [],
            "block_known_secrets": True,
            "aad_kill_on_leak": True,
            "blocked_patterns": [],
        },
        "policy": policy_sec,
        "servers": [server_entry],
    }


def _compute_unified_diff(before: str | None, after: str, *, label: str) -> str:
    before_lines = (before or "").splitlines(keepends=True)
    after_lines = after.splitlines(keepends=True)
    return "".join(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile=f"{label} (current)",
            tofile=f"{label} (candidate)",
        )
    )


def _format_cli_command(proposal: OnboardingProposal, options: OnboardingRenderOptions) -> str:
    if options.target_format == "airlock":
        parts = [
            "mellyn-pin",
            "-o",
            str(options.config_path or Path("airlock_policy.toml")),
            "--policy-id",
            options.policy_id,
            "--max-payload-bytes",
            str(options.max_payload_bytes),
        ]
        for root in options.workspace_roots:
            if root.strip():
                parts.extend(["--workspace-root", root.strip()])
        if options.approve_safe:
            parts.append("--approve-safe")
        if proposal.command:
            parts.append("--")
            parts.extend(proposal.command)
        return " ".join(shlex.quote(p) for p in parts)

    parts = ["mellyn", "pin", "--name", proposal.server_name]
    if proposal.preset is not None:
        parts.extend(["--preset", proposal.preset])
    parts.append("--trusted" if proposal.trusted else "--untrusted")
    if proposal.transport == "stdio":
        for env_key in proposal.pass_env:
            parts.extend(["--allow-env", env_key])
    if options.config_path is not None:
        parts.extend(["--config", str(options.config_path)])
    if options.approve_safe:
        parts.append("--approve-safe")
    if proposal.transport == "streamable-http" and proposal.url is not None:
        parts.extend(["--url", proposal.url])
    elif proposal.command:
        parts.append("--")
        parts.extend(proposal.command)
    return " ".join(shlex.quote(p) for p in parts)


def _render_airlock_proposal(
    proposal: OnboardingProposal,
    options: OnboardingRenderOptions,
    *,
    original_text: str | None,
) -> RenderedOnboardingProposal:
    from mellyn.airlock.models import ToolDefinition
    from mellyn.airlock.pin_cli import PinInspectionError, PinInspectionResult, render_starter_policy_toml

    unpinned_policy: Literal["aad_fire", "filter"] = (
        "aad_fire" if options.unpinned_tool_policy == "aad_fire" else "filter"
    )
    tool_defs = [ToolDefinition.model_validate(raw) for raw in proposal.tools]
    # Recompute wire_dict pins so omitted defaults (description="", inputSchema={}) match verify_tools_list.
    wire_pins = {tool.name: sha256_exact(tool.wire_dict()) for tool in tool_defs}
    wire_manifest = sha256_exact([tool.wire_dict() for tool in tool_defs])
    inspection = PinInspectionResult(
        tools=tool_defs,
        tool_pins=wire_pins,
        manifest_sha256=wire_manifest,
        instructions_sha256=proposal.instructions_sha256,
        paginated=proposal.paginated,
        warnings=list(proposal.warnings),
        suspicious_tools=list(proposal.suspicious_tools),
    )
    try:
        rendered_toml = render_starter_policy_toml(
            inspection,
            policy_id=options.policy_id,
            max_payload_bytes=options.max_payload_bytes,
            approve_safe=options.approve_safe,
            workspace_roots=options.workspace_roots,
            unpinned_tool_policy=unpinned_policy,
            tool_allow_overrides=options.tool_allow_overrides or None,
            pin_instructions=True if proposal.instructions_sha256 is not None else False,
        )
    except (PinInspectionError, ValueError) as exc:
        raise OnboardingError(str(exc)) from exc

    label = str(options.config_path) if options.config_path is not None else "airlock_policy.toml"
    return RenderedOnboardingProposal(
        target_format="airlock",
        toml_text=rendered_toml,
        unified_diff=_compute_unified_diff(original_text, rendered_toml, label=label),
        cli_command=_format_cli_command(proposal, options),
        in_place_spliced=False,
        original_text=original_text,
    )


def _as_json_dict(raw: object, label: str) -> dict[str, JsonValue]:
    if not isinstance(raw, Mapping):
        raise OnboardingError(f"{label} must be a TOML table/object.")
    return dict(as_json_object(raw))


def render_proposal(
    proposal: OnboardingProposal,
    options: OnboardingRenderOptions | None = None,
    *,
    splice_fn: Callable[[str, str, str], str] | None = None,
) -> RenderedOnboardingProposal:
    """
    Render a validated candidate `mellyn.toml` (Gateway v2) or `AirlockPolicy` TOML from `proposal`,
    together with a unified diff and exact equivalent CLI command.
    """
    opts = options or OnboardingRenderOptions()
    if opts.approve_safe and not proposal.approve_safe_eligible:
        raise OnboardingError(
            "Refusing --approve-safe because server instructions or tool definitions triggered security warnings."
        )

    original_text: str | None = None
    if opts.existing_toml_text is not None:
        original_text = opts.existing_toml_text.replace("\r\n", "\n")
    elif opts.config_path is not None and opts.config_path.exists():
        cfg_path = opts.config_path
        try:
            if is_link_or_junction(cfg_path) or is_link_or_junction(cfg_path.parent):
                raise OnboardingError(f"Refusing symlink config path '{cfg_path}'.")
        except OSError as exc:
            raise OnboardingError(f"Unable to inspect config path '{cfg_path}': {exc}") from exc
        if cfg_path.is_dir():
            raise OnboardingError(f"Config path '{cfg_path}' is a directory.")
        raw_bytes = cfg_path.read_bytes()
        if len(raw_bytes) > MAX_POLICY_BYTES:
            raise OnboardingError("Unified config exceeds maximum byte size.")
        original_text = raw_bytes.decode("utf-8").replace("\r\n", "\n")

    if opts.target_format == "airlock":
        return _render_airlock_proposal(proposal, opts, original_text=original_text)

    effective_workspace = proposal.workspace if opts.workspace_mcp_server is None else opts.workspace_mcp_server
    server_entry = server_entry_to_dict(
        server_name=proposal.server_name,
        transport=proposal.transport,
        command=proposal.command,
        url=proposal.url,
        oauth=proposal.oauth,
        preset=proposal.preset,
        trusted=proposal.trusted,
        tools_sha256=proposal.tools_sha256,
        tool_pins=proposal.tool_pins,
        instructions_sha256=proposal.instructions_sha256 if opts.pin_instructions else None,
        workspace=effective_workspace,
        pass_env=proposal.pass_env if proposal.transport == "stdio" else (),
    )

    if original_text is not None:
        base_dir = opts.config_path.parent.resolve() if opts.config_path is not None else Path.cwd()
        dummy_cfg = opts.config_path if opts.config_path is not None else (base_dir / "mellyn.toml")
        parsed_raw = tomllib.loads(original_text)
        try:
            parse_unified_dict(parsed_raw, base_dir=base_dir, config_path=dummy_cfg)
        except (PolicyLoadError, ValueError) as exc:
            raise OnboardingError(f"Existing config is invalid: {exc}") from exc
        data = _as_json_dict(parsed_raw, "Unified config root")
        raw_servers = data.get("servers", [])
        if not isinstance(raw_servers, list):
            raise OnboardingError("Unified config 'servers' must be a list.")
        servers: list[JsonValue] = list(raw_servers)
        replaced = False
        for idx, existing in enumerate(servers):
            if isinstance(existing, Mapping) and existing.get("name") == proposal.server_name:
                servers[idx] = server_entry
                replaced = True
                break
        if not replaced:
            servers.append(server_entry)
        data["servers"] = servers
    else:
        data = dict(
            build_starter_unified_dict(
                server_entry=server_entry,
                server_name=proposal.server_name,
                preset=proposal.preset,
                tools=proposal.tools,
                warnings=proposal.warnings,
                approve_safe=opts.approve_safe,
            )
        )

    if original_text is not None and opts.approve_safe:
        safe_tiers, safe_caps = derive_safe_policy_entries(
            server_name=proposal.server_name,
            preset=proposal.preset,
            tools=proposal.tools,
            warnings=proposal.warnings,
        )
        if safe_tiers or safe_caps:
            policy_sec = _as_json_dict(data.setdefault("policy", {}), "policy")
            data["policy"] = policy_sec
            if safe_tiers:
                tiers_map = _as_json_dict(policy_sec.setdefault("tool_risk_tiers", {}), "policy.tool_risk_tiers")
                policy_sec["tool_risk_tiers"] = tiers_map
                for k, v in safe_tiers.items():
                    tiers_map.setdefault(k, v)
            if safe_caps:
                caps_map = _as_json_dict(policy_sec.setdefault("tool_capabilities", {}), "policy.tool_capabilities")
                policy_sec["tool_capabilities"] = caps_map
                for cap_k, cap_v in safe_caps.items():
                    caps_map.setdefault(cap_k, cap_v)

    if opts.tool_risk_overrides:
        policy_sec = _as_json_dict(data.setdefault("policy", {}), "policy")
        data["policy"] = policy_sec
        tiers_map = _as_json_dict(policy_sec.setdefault("tool_risk_tiers", {}), "policy.tool_risk_tiers")
        policy_sec["tool_risk_tiers"] = tiers_map
        for tname, tier_val in opts.tool_risk_overrides.items():
            tiers_map[f"{proposal.server_name}/{tname}"] = tier_val

    if opts.unpinned_tool_policy is not None:
        policy_sec = _as_json_dict(data.setdefault("policy", {}), "policy")
        data["policy"] = policy_sec
        if opts.unpinned_tool_policy == "aad_fire":
            policy_sec["unpinned_tool_policy"] = "deny"
        else:
            policy_sec["unpinned_tool_policy"] = opts.unpinned_tool_policy

    if opts.allowed_egress_domains:
        egress_sec = _as_json_dict(data.setdefault("egress", {}), "egress")
        data["egress"] = egress_sec
        existing_doms = egress_sec.get("allowed_domains", [])
        if not isinstance(existing_doms, list):
            raise OnboardingError("egress.allowed_domains must be a list.")
        merged_doms: list[JsonValue] = list(existing_doms)
        for dom in opts.allowed_egress_domains:
            norm = validate_egress_domain(dom)
            if norm not in merged_doms:
                merged_doms.append(norm)
        egress_sec["allowed_domains"] = merged_doms

    if opts.max_payload_bytes != 65_536:
        runtime_sec = _as_json_dict(data.setdefault("runtime", {}), "runtime")
        data["runtime"] = runtime_sec
        runtime_sec["max_payload_bytes"] = opts.max_payload_bytes

    has_extra_policy_edits = bool(
        opts.tool_risk_overrides
        or opts.unpinned_tool_policy is not None
        or opts.allowed_egress_domains
        or opts.max_payload_bytes != 65_536
        or (opts.approve_safe and original_text is not None)
    )
    rendered_toml: str | None = None
    in_place_spliced = False
    if original_text is not None and not has_extra_policy_edits:
        block_lines: list[str] = []
        emit_server_block(block_lines, server_entry)
        block_text = "\n".join(block_lines).rstrip() + "\n"
        do_splice = splice_server_block if splice_fn is None else splice_fn
        candidate = do_splice(original_text, proposal.server_name, block_text)
        try:
            if tomllib.loads(candidate) == data:
                rendered_toml = candidate
                in_place_spliced = True
        except tomllib.TOMLDecodeError:
            rendered_toml = None

    if rendered_toml is None:
        rendered_toml = serialize_unified_toml(data)

    validate_base = opts.config_path.parent.resolve() if opts.config_path is not None else Path.cwd()
    validate_cfg = opts.config_path if opts.config_path is not None else (validate_base / "mellyn.toml")
    try:
        parse_unified_dict(tomllib.loads(rendered_toml), base_dir=validate_base, config_path=validate_cfg)
    except (PolicyLoadError, tomllib.TOMLDecodeError, ValueError) as exc:
        raise OnboardingError(f"Rendered unified config failed fail-closed validation: {exc}") from exc

    diff_label = str(opts.config_path) if opts.config_path is not None else "mellyn.toml"
    return RenderedOnboardingProposal(
        target_format="gateway",
        toml_text=rendered_toml,
        unified_diff=_compute_unified_diff(original_text, rendered_toml, label=diff_label),
        cli_command=_format_cli_command(proposal, options or OnboardingRenderOptions()),
        in_place_spliced=in_place_spliced,
        original_text=original_text,
    )


def apply_proposal(
    proposal: OnboardingProposal,
    rendered: RenderedOnboardingProposal,
    target_path: Path,
    *,
    approve_safe: bool = False,
    link_checker: Callable[[Path], bool] | None = None,
    warn_stream: TextIO | None = None,
) -> Path:
    """
    Atomically write a validated `RenderedOnboardingProposal` to `target_path` (CLI-only entrypoint).

    Refuses symlinks/junctions/directories, re-validates round-trip TOML before touching disk, and fails
    closed if `approve_safe=True` while `proposal.approve_safe_eligible` is False.
    """
    if approve_safe and not proposal.approve_safe_eligible:
        raise OnboardingError(
            "Refusing --approve-safe because server instructions or tool definitions triggered security warnings."
        )
    checker = is_link_or_junction if link_checker is None else link_checker
    try:
        if checker(target_path) or checker(target_path.parent):
            raise OnboardingError(f"Refusing symlink or junction target '{target_path}'.")
    except OSError as exc:
        raise OnboardingError(f"Unable to inspect config path '{target_path}': {exc}") from exc
    if target_path.exists() and target_path.is_dir():
        raise OnboardingError(f"Config path '{target_path}' is a directory.")

    if rendered.target_format == "airlock":
        from mellyn.airlock.models import parse_airlock_policy_toml

        parse_airlock_policy_toml(rendered.toml_text)
    else:
        try:
            parse_unified_dict(
                tomllib.loads(rendered.toml_text),
                base_dir=target_path.parent.resolve(),
                config_path=target_path,
            )
        except (PolicyLoadError, tomllib.TOMLDecodeError, ValueError) as exc:
            raise OnboardingError(f"Rendered config failed validation: {exc}") from exc

    target_path.parent.mkdir(parents=True, exist_ok=True)
    if rendered.target_format == "gateway" and rendered.original_text is not None and not rendered.in_place_spliced:
        backup_path = target_path.with_name(f"{target_path.name}.bak")
        try:
            write_atomic_text(backup_path, rendered.original_text, link_checker=checker)
        except OSError as exc:
            raise OnboardingError(f"Could not write backup '{backup_path}': {exc}") from exc
        stream = sys.stderr if warn_stream is None else warn_stream
        print(
            f"mellyn pin: could not update '{target_path.name}' in place, so it was rewritten and its comments "
            f"were not kept; the previous version is saved as '{backup_path.name}'.",
            file=stream,
        )

    try:
        write_atomic_text(target_path, rendered.toml_text, link_checker=checker)
    except OSError as exc:
        raise OnboardingError(f"Could not write '{target_path}': {exc}") from exc
    return target_path


def build_cli_stdio_launch_spec(
    server_name: str,
    command: Sequence[str],
    *,
    timeout_seconds: float = DEFAULT_ONBOARDING_TIMEOUT_SECONDS,
) -> ServerLaunchSpec:
    """Validate CLI `--inspect NAME -- <argv...>` inputs and construct a `ServerLaunchSpec`."""
    if not isinstance(server_name, str) or not SERVER_NAME.fullmatch(server_name):
        raise OnboardingError(f"Server name '{server_name}' must use lowercase letters, digits, and single hyphens.")
    argv_list = list(command)
    ok, reason = validate_argv({"argv": argv_list})
    if not ok:
        raise OnboardingError(f"Command rejected for --inspect '{server_name}': {reason}")
    return ServerLaunchSpec.from_cli_stdio(
        server_name=server_name,
        command=tuple(argv_list),
        timeout_seconds=timeout_seconds,
    )


def has_configured_server(config_path: Path, server_name: str) -> bool:
    """Return True if `server_name` is defined in `config_path`'s `[[servers]]`, raising `OnboardingError` on error."""
    try:
        if is_link_or_junction(config_path) or is_link_or_junction(config_path.parent):
            raise OnboardingError(f"Refusing symlink or junction config path '{config_path}'.")
        cfg = load_unified_config(config_path)
    except (PolicyLoadError, OSError, ValueError) as exc:
        raise OnboardingError(f"Cannot load unified config '{config_path}': {exc}") from exc
    return any(spec.name == server_name for spec in cfg.gateway.servers)


def normalize_egress_domain_for_onboarding(domain: str) -> str:
    """Validate and normalize one outbound domain via `validate_egress_domain`."""
    return validate_egress_domain(domain)


def describe_configured_servers(config_path: Path) -> JsonObject:
    """
    Summarize configured servers and pins from `config_path` for `mellyn ui` without exposing `env`, `oauth` secrets,
    `command` argv, or host filesystem paths in the returned summary (only `config_path.name`). Raised
    `OnboardingError` messages may include the operator-supplied `config_path`.
    """
    try:
        if is_link_or_junction(config_path) or is_link_or_junction(config_path.parent):
            raise OnboardingError(f"Refusing symlink or junction config path '{config_path}'.")
        if not config_path.is_file():
            raise OnboardingError(f"Config path does not exist: '{config_path}'.")
        cfg = load_unified_config(config_path)
    except (PolicyLoadError, OSError, ValueError) as exc:
        raise OnboardingError(f"Cannot load unified config '{config_path}': {exc}") from exc

    servers_out: list[JsonValue] = []
    for spec in cfg.gateway.servers:
        pins_map = cfg.policy.pinned_per_tool_hashes.get(spec.name, {})
        pins_json: JsonObject = {str(k): str(v) for k, v in sorted(pins_map.items())}
        tools_sha = cfg.policy.pinned_tool_hashes.get(spec.name)
        instr_sha = cfg.policy.pinned_instructions_hashes.get(spec.name) or spec.instructions_sha256
        servers_out.append(
            {
                "name": spec.name,
                "transport": spec.transport,
                "preset": cfg.policy.server_presets.get(spec.name),
                "trusted": spec.name in cfg.policy.trusted_mcp_servers,
                "workspace": spec.name in cfg.policy.workspace_mcp_servers,
                "source": "config",
                "ephemeral": False,
                "has_tools_pin": bool(tools_sha or pins_json),
                "tools_sha256": tools_sha,
                "instructions_sha256": instr_sha,
                "tool_pins": pins_json,
                "pinned_tool_count": len(pins_json),
            }
        )

    defaults_obj: JsonObject = {
        "allowed_egress_domains": [str(d) for d in sorted(cfg.policy.allowed_egress_domains)],
        "unpinned_tool_policy": cfg.policy.unpinned_tool_policy,
        "workspace_mcp_servers": [str(s) for s in sorted(cfg.policy.workspace_mcp_servers)],
    }
    return {
        "config_configured": True,
        "config_name": config_path.name,
        "servers": servers_out,
        "defaults": defaults_obj,
    }


_FLOATING_TAGS = frozenset({"latest", "next", "canary", "beta", "alpha", "rc", "dev", "nightly", "edge"})
_NPM_EXACT_VERSION_RE = re.compile(r"^v?[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[0-9A-Za-z.+-]+)?$")
_PY_EXACT_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_.,-]+\])?==[0-9][A-Za-z0-9._-]*$")

_NPX_VALUE_FLAGS = frozenset({"-p", "--package", "-c", "--call", "--shell", "--userconfig"})
_UVX_VALUE_FLAGS = frozenset(
    {
        "--from",
        "-p",
        "--python",
        "--with",
        "--with-editable",
        "--with-requirements",
        "-r",
        "--index-url",
        "-i",
        "--extra-index-url",
        "--find-links",
        "-f",
        "--index",
        "--default-index",
        "-C",
        "--directory",
    }
)
_DOCKER_VALUE_FLAGS = frozenset(
    {
        "-e",
        "--env",
        "--env-file",
        "-v",
        "--volume",
        "--mount",
        "-p",
        "--publish",
        "--name",
        "--network",
        "--net",
        "-w",
        "--workdir",
        "-u",
        "--user",
        "--entrypoint",
        "--platform",
        "-l",
        "--label",
        "-m",
        "--memory",
        "--cpus",
        "--pid",
        "--ipc",
        "--cap-add",
        "--cap-drop",
        "--security-opt",
        "--add-host",
        "--dns",
        "-h",
        "--hostname",
        "--restart",
        "--pull",
        "--log-driver",
        "--log-opt",
        "--ulimit",
        "--cidfile",
    }
)


def _exe_basename(token: str) -> str:
    name = token.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def _is_local_package_path(pkg: str) -> bool:
    if pkg.startswith(("./", "../", ".\\", "..\\", "/", "\\")):
        return True
    if len(pkg) >= 2 and pkg[1] == ":" and pkg[0].isalpha():
        return True
    lower = pkg.lower()
    return lower.endswith((".js", ".mjs", ".cjs", ".ts"))


def _has_exact_npm_pin(pkg: str) -> bool:
    if pkg.startswith("@"):
        if "/" not in pkg:
            return False
        _, _, rest = pkg.partition("/")
        if "@" not in rest:
            return False
        spec = rest.partition("@")[2]
    else:
        if "@" not in pkg:
            return False
        spec = pkg.partition("@")[2]
    if spec.lower() in _FLOATING_TAGS:
        return False
    return _NPM_EXACT_VERSION_RE.fullmatch(spec) is not None


def _extract_npx_packages(args: Sequence[str]) -> list[str]:
    packages: list[str] = []
    positional: str | None = None
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            if idx + 1 < len(args) and positional is None:
                positional = args[idx + 1]
            break
        if tok in _NPX_VALUE_FLAGS:
            if tok in ("-p", "--package") and idx + 1 < len(args):
                packages.append(args[idx + 1])
            idx += 2
            continue
        if tok.startswith("--package="):
            packages.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        positional = tok
        break
    if not packages and positional is not None:
        packages.append(positional)
    return packages


def _extract_uvx_package(args: Sequence[str]) -> str | None:
    from_pkg: str | None = None
    positional: str | None = None
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            if idx + 1 < len(args) and positional is None:
                positional = args[idx + 1]
            break
        if tok in _UVX_VALUE_FLAGS:
            if tok == "--from" and idx + 1 < len(args):
                from_pkg = args[idx + 1]
            idx += 2
            continue
        if tok.startswith("--from="):
            from_pkg = tok.split("=", 1)[1]
            idx += 1
            continue
        if tok.startswith("-") and "=" in tok:
            idx += 1
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        positional = tok
        break
    return from_pkg or positional


def _extract_docker_run_image(args: Sequence[str]) -> str | None:
    idx = 0
    while idx < len(args) and args[idx].startswith("-"):
        tok = args[idx]
        if tok in ("-H", "--host", "--context", "--config", "-l", "--log-level"):
            idx += 2
        else:
            idx += 1
    if idx >= len(args) or args[idx] != "run":
        return None
    idx += 1
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            return args[idx + 1] if idx + 1 < len(args) else None
        if tok in _DOCKER_VALUE_FLAGS:
            idx += 2
            continue
        if tok.startswith("-") and "=" in tok:
            idx += 1
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return tok
    return None


def detect_floating_package_warnings(command: Sequence[str], *, server_name: str) -> tuple[str, ...]:
    """
    Detect unversioned or floating-tag package runner invocations (`npx`, `uvx`, `pipx`, `docker run`).

    AgBOM tool pins catch changes to tool schemas, not upstream code changes between runner executions.
    """
    if not command:
        return ()
    exe = _exe_basename(command[0])
    rest = list(command[1:])
    warnings: list[str] = []

    if exe in ("npx", "pnpx", "bunx"):
        for pkg in _extract_npx_packages(rest):
            if not pkg or _is_local_package_path(pkg):
                continue
            if not _has_exact_npm_pin(pkg):
                base = (
                    pkg
                    if pkg.startswith("@") and "/" in pkg and "@" not in pkg.partition("/")[2]
                    else pkg.rsplit("@", 1)[0]
                )
                if not base:
                    base = pkg
                warnings.append(
                    f"Server '{server_name}' runs floating npm package '{pkg}' via {exe}; "
                    "AgBOM pins catch tool-list changes, not code changes between runs "
                    f"(pin an exact version such as '{base}@<version>')."
                )
    elif exe in ("uvx", "pipx") or (exe == "uv" and len(rest) >= 2 and rest[0] == "tool" and rest[1] == "run"):
        sub_args = rest[2:] if exe == "uv" else rest
        uvx_pkg = _extract_uvx_package(sub_args)
        if uvx_pkg and not _is_local_package_path(uvx_pkg) and _PY_EXACT_PIN_RE.fullmatch(uvx_pkg) is None:
            py_base = uvx_pkg.split("=")[0].split(">")[0].split("<")[0].split("~")[0]
            warnings.append(
                f"Server '{server_name}' runs floating Python package '{uvx_pkg}' via {exe}; "
                "AgBOM pins catch tool-list changes, not code changes between runs "
                f"(pin an exact version with '==' such as '{py_base}==<version>')."
            )
    elif exe == "docker":
        image = _extract_docker_run_image(rest)
        if image and "@sha256:" not in image:
            last_seg = image.rsplit("/", 1)[-1]
            has_tag = ":" in last_seg
            tag = last_seg.rsplit(":", 1)[1].lower() if has_tag else ""
            if not has_tag or tag in _FLOATING_TAGS:
                warnings.append(
                    f"Server '{server_name}' runs floating container image '{image}' via docker; "
                    "AgBOM pins catch tool-list changes, not image layer updates between runs "
                    "(pin an immutable tag or '@sha256:<digest>')."
                )

    return tuple(dict.fromkeys(warnings))
