"""
Client MCP configuration importer (`mellyn import <client-config.json>`).

Converts Claude Desktop / Cursor / Claude Code (`mcpServers`) and VS Code (`servers`) JSON
configurations into a fail-closed, tool-pinned unified `mellyn.toml` (`schema_version = 2`) without
mutating the source file or copying secrets:
- Strips ALL environment variable values and HTTP header values before rendering or printing.
- Emits only variable names (`pass_env`, `[servers.oauth] bearer_token_env`) and an export checklist.
- Runs quarantined inspection (`initialize` + `tools/list`) with zero source secrets by default; an
  operator may opt in one explicitly named variable at a time via `--inspect-with-source-env NAME`.
- Warns on floating `npx`, `uvx`, `pipx`, `uv tool run`, or `docker run` package/image specifiers.
- Self-validates the rendered TOML with `parse_unified_dict` before writing atomically.

Stdlib + `mellyn.*` only, zero Pydantic, zero `typing.cast`, strict JSON parsing only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, TextIO

from mellyn.core.audit_storage import is_link_or_junction, write_atomic_text
from mellyn.core.normalize import JsonObject, JsonValue
from mellyn.core.strict_input import StrictJsonError, strict_json_loads
from mellyn.gateway_config import SERVER_NAME
from mellyn.legacy_env import LEGACY_ENV_PREFIX
from mellyn.oauth_client import OAuthClientConfig
from mellyn.onboarding import (
    DEFAULT_ONBOARDING_TIMEOUT_SECONDS,
    OnboardingError,
    OnboardingProposal,
    ServerLaunchSpec,
    derive_safe_policy_entries,
    detect_floating_package_warnings,
    inspect_server,
    serialize_unified_toml,
    server_entry_to_dict,
)
from mellyn.policy import validate_argv
from mellyn.policy_loader import MAX_POLICY_BYTES, PolicyLoadError
from mellyn.safe_http import validate_outbound_url
from mellyn.transport.env import is_forbidden_env_name
from mellyn.unified_config import parse_unified_dict

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SENSITIVE_ENV_PREFIXES: tuple[str, ...] = ("MELLYN_", LEGACY_ENV_PREFIX)
_HTTP_TRANSPORT_ALIASES = frozenset({"http", "streamable-http", "streamablehttp"})


class ImportConfigError(RuntimeError):
    """Raised fail-closed when client MCP JSON cannot be safely parsed, inspected, or converted."""


@dataclass(frozen=True)
class ParsedClientServer:
    """Normalized MCP server specification extracted from a client JSON config (no secrets persisted)."""

    source_name: str
    normalized_name: str
    transport: Literal["stdio", "streamable-http"]
    command: tuple[str, ...] = ()
    url: str | None = None
    pass_env: tuple[str, ...] = ()
    stripped_env_names: tuple[str, ...] = ()
    source_env: Mapping[str, str] = field(default_factory=dict, repr=False, compare=False)
    dropped_forbidden_env_names: tuple[str, ...] = ()
    oauth: OAuthClientConfig | None = None
    bearer_token_env: str | None = None
    stripped_header_names: tuple[str, ...] = ()
    floating_warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class ImportedServerReport:
    """Inspection outcome and warnings for one imported server."""

    server: ParsedClientServer
    proposal: OnboardingProposal
    all_warnings: tuple[str, ...]


@dataclass(frozen=True)
class ImportResult:
    """Complete result from importing a client JSON file into unified `mellyn.toml`."""

    output_path: Path
    toml_text: str
    servers: tuple[ImportedServerReport, ...]
    skipped_disabled: tuple[str, ...]
    stripped_env_vars: tuple[str, ...]
    stripped_bearer_envs: tuple[str, ...]
    warnings: tuple[str, ...]
    client_snippet: dict[str, object]
    wrote_file: bool


def normalize_server_name(raw_name: str) -> str:
    """Normalize an arbitrary JSON server key into a valid `SERVER_NAME` (`[a-z0-9-]`)."""
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise ImportConfigError("Server name in client config must be a non-empty string.")
    collapsed = re.sub(r"[^a-z0-9]+", "-", raw_name.strip().lower()).strip("-")
    trimmed = collapsed[:63].strip("-")
    if not trimmed or SERVER_NAME.fullmatch(trimmed) is None:
        raise ImportConfigError(f"Server name {raw_name!r} cannot be normalized to lowercase alphanumeric + hyphens.")
    return trimmed


def _parse_env_var_names(raw_flags: Sequence[str], *, flag_name: str) -> tuple[str, ...]:
    names: list[str] = []
    seen: set[str] = set()
    for raw_entry in raw_flags:
        if not isinstance(raw_entry, str):
            raise ImportConfigError(f"{flag_name} entries must be strings.")
        for part in raw_entry.split(","):
            name = part.strip()
            if not name or _ENV_KEY_RE.fullmatch(name) is None:
                raise ImportConfigError(f"Invalid environment variable name '{name}' in {flag_name}.")
            if name.upper().startswith(_SENSITIVE_ENV_PREFIXES) or is_forbidden_env_name(name):
                raise ImportConfigError(f"Refusing protected environment variable '{name}' in {flag_name}.")
            if name not in seen:
                seen.add(name)
                names.append(name)
    return tuple(names)


def _extract_server_map(parsed: object, source_path: Path) -> dict[str, object]:
    if not isinstance(parsed, dict):
        raise ImportConfigError(f"Client config '{source_path}' must contain a JSON object.")
    has_mcp = "mcpServers" in parsed
    has_vscode = "servers" in parsed
    if has_mcp and has_vscode:
        raise ImportConfigError(
            f"Client config '{source_path}' contains both 'mcpServers' and 'servers'; keep only one."
        )
    container: object | None = parsed.get("mcpServers") if has_mcp else parsed.get("servers")
    if not isinstance(container, dict) or not container:
        raise ImportConfigError(
            f"Client config '{source_path}' must define a non-empty 'mcpServers' or 'servers' object."
        )
    out: dict[str, object] = {}
    for key, val in container.items():
        if not isinstance(key, str):
            raise ImportConfigError("Server entry names must be JSON strings.")
        out[key] = val
    return out


def _parse_http_headers(
    raw_headers: object,
    *,
    raw_name: str,
    normalized_name: str,
) -> tuple[OAuthClientConfig | None, str | None, tuple[str, ...], list[str]]:
    if raw_headers is None:
        return None, None, (), []
    if not isinstance(raw_headers, dict):
        raise ImportConfigError(f"Server '{raw_name}'.headers must be a JSON object.")
    stripped_names: list[str] = []
    bearer_env: str | None = None
    oauth_cfg: OAuthClientConfig | None = None
    extra_warnings: list[str] = []

    for h_key, h_val in raw_headers.items():
        if not isinstance(h_key, str) or not h_key.strip() or not isinstance(h_val, str):
            raise ImportConfigError(f"Server '{raw_name}'.headers entries must map header names to strings.")
        header_name = h_key.strip()
        stripped_names.append(header_name)
        if header_name.lower() == "authorization" and h_val.strip().lower().startswith("bearer "):
            env_var = f"{normalized_name.upper().replace('-', '_')}_BEARER_TOKEN"
            if bearer_env is None:
                bearer_env = env_var
                oauth_cfg = OAuthClientConfig(flow="bearer_env", bearer_token_env=env_var)
        elif header_name.lower() == "authorization":
            extra_warnings.append(
                f"Server '{normalized_name}' had non-Bearer '{header_name}' header stripped; configure OAuth manually."
            )
        else:
            extra_warnings.append(
                f"Server '{normalized_name}' had header '{header_name}' stripped; static custom headers are not stored."
            )

    return oauth_cfg, bearer_env, tuple(stripped_names), extra_warnings


def _parse_stdio_env(
    raw_env: object,
    *,
    raw_name: str,
    normalized_name: str,
) -> tuple[tuple[str, ...], tuple[str, ...], dict[str, str], tuple[str, ...], list[str]]:
    if raw_env is None:
        return (), (), {}, (), []
    if not isinstance(raw_env, dict):
        raise ImportConfigError(f"Server '{raw_name}'.env must be a JSON object.")
    pass_env: list[str] = []
    stripped_names: list[str] = []
    source_env: dict[str, str] = {}
    dropped: list[str] = []
    warnings: list[str] = []

    for k, v in raw_env.items():
        if not isinstance(k, str) or not _ENV_KEY_RE.fullmatch(k) or not isinstance(v, str):
            raise ImportConfigError(f"Server '{raw_name}'.env must map valid environment variable names to strings.")
        if "\x00" in v:
            raise ImportConfigError(f"Server '{raw_name}'.env['{k}'] contains an invalid NUL byte.")
        if k.upper().startswith(_SENSITIVE_ENV_PREFIXES) or is_forbidden_env_name(k):
            dropped.append(k)
            warnings.append(
                f"Dropped restricted environment variable '{k}' from server '{normalized_name}' (never forwarded)."
            )
            continue
        if k not in pass_env:
            pass_env.append(k)
        stripped_names.append(k)
        source_env[k] = v

    return tuple(pass_env), tuple(stripped_names), source_env, tuple(dropped), warnings


def parse_client_mcp_config(
    source_path: Path,
    *,
    selected_servers: Sequence[str] = (),
) -> tuple[tuple[ParsedClientServer, ...], tuple[str, ...]]:
    """
    Parse Claude Desktop / Cursor / VS Code JSON strictly without copying or exposing secrets.

    Returns `(parsed_servers, skipped_disabled_names)`.
    """
    if is_link_or_junction(source_path) or is_link_or_junction(source_path.parent):
        raise ImportConfigError(f"Refusing symlink or junction client config path '{source_path}'.")
    if not source_path.is_file():
        raise ImportConfigError(f"Client config file does not exist: '{source_path}'.")

    raw_bytes = source_path.read_bytes()
    if len(raw_bytes) > MAX_POLICY_BYTES:
        raise ImportConfigError(f"Client config '{source_path.name}' exceeds maximum supported size.")
    try:
        parsed_json = strict_json_loads(raw_bytes)
    except (UnicodeDecodeError, StrictJsonError, ValueError, TypeError) as exc:
        raise ImportConfigError(f"Failed to parse client config '{source_path.name}': {exc}") from exc

    server_map = _extract_server_map(parsed_json, source_path)
    selected_set = {s.strip().lower() for s in selected_servers if isinstance(s, str) and s.strip()}

    parsed_servers: list[ParsedClientServer] = []
    skipped_disabled: list[str] = []
    seen_normalized: dict[str, str] = {}
    matched_selected: set[str] = set()

    for raw_name, raw_entry in server_map.items():
        norm_name = normalize_server_name(raw_name)
        if selected_set and raw_name.strip().lower() not in selected_set and norm_name not in selected_set:
            continue
        if selected_set:
            matched_selected.add(raw_name.strip().lower())
            matched_selected.add(norm_name)
        if norm_name in seen_normalized:
            raise ImportConfigError(
                f"Server names '{seen_normalized[norm_name]}' and '{raw_name}' collide after "
                f"normalization to '{norm_name}'."
            )
        seen_normalized[norm_name] = raw_name

        if not isinstance(raw_entry, dict):
            raise ImportConfigError(f"Server '{raw_name}' definition must be a JSON object.")
        disabled_val = raw_entry.get("disabled", False)
        if not isinstance(disabled_val, bool):
            raise ImportConfigError(f"Server '{raw_name}'.disabled must be a boolean.")
        if disabled_val:
            skipped_disabled.append(raw_name)
            continue

        raw_type = raw_entry.get("type", raw_entry.get("transport"))
        type_str = raw_type.strip().lower() if isinstance(raw_type, str) else ""
        if raw_type is not None and not isinstance(raw_type, str):
            raise ImportConfigError(f"Server '{raw_name}' transport/type must be a string.")
        if type_str == "sse":
            raise ImportConfigError(
                f"Server '{raw_name}' uses legacy 'sse' transport; Mellyn supports 'stdio' and 'streamable-http' only."
            )

        has_url = raw_entry.get("url") is not None
        is_http = has_url or type_str in _HTTP_TRANSPORT_ALIASES
        if is_http:
            raw_url = raw_entry.get("url")
            if not isinstance(raw_url, str) or not raw_url.strip():
                raise ImportConfigError(f"Remote server '{raw_name}' requires a non-empty 'url'.")
            try:
                clean_url = validate_outbound_url(raw_url.strip(), allow_loopback_http=False)
            except ValueError as exc:
                raise ImportConfigError(f"Remote server '{raw_name}' URL rejected: {exc}") from exc
            oauth_cfg, bearer_env, stripped_headers, hdr_warnings = _parse_http_headers(
                raw_entry.get("headers"),
                raw_name=raw_name,
                normalized_name=norm_name,
            )
            parsed_servers.append(
                ParsedClientServer(
                    source_name=raw_name,
                    normalized_name=norm_name,
                    transport="streamable-http",
                    url=clean_url,
                    oauth=oauth_cfg,
                    bearer_token_env=bearer_env,
                    stripped_header_names=stripped_headers,
                    floating_warnings=tuple(hdr_warnings),
                )
            )
            continue

        if type_str and type_str != "stdio":
            raise ImportConfigError(
                f"Server '{raw_name}' specifies unsupported transport {raw_type!r}; "
                "expected 'stdio' or 'streamable-http'."
            )
        raw_cmd = raw_entry.get("command")
        if not isinstance(raw_cmd, str) or not raw_cmd.strip():
            raise ImportConfigError(f"Stdio server '{raw_name}' requires a non-empty string 'command'.")
        raw_args = raw_entry.get("args", [])
        if not isinstance(raw_args, list) or not all(isinstance(a, str) for a in raw_args):
            raise ImportConfigError(f"Stdio server '{raw_name}'.args must be a JSON array of strings.")
        argv = (raw_cmd, *raw_args)
        argv_ok, argv_reason = validate_argv({"argv": list(argv)})
        if not argv_ok:
            raise ImportConfigError(f"Stdio server '{raw_name}' command rejected: {argv_reason}")

        pass_env, stripped_env_names, source_env, dropped_env, env_warnings = _parse_stdio_env(
            raw_entry.get("env"),
            raw_name=raw_name,
            normalized_name=norm_name,
        )
        pkg_warnings = detect_floating_package_warnings(argv, server_name=norm_name)
        combined_warnings = tuple(dict.fromkeys([*env_warnings, *pkg_warnings]))
        parsed_servers.append(
            ParsedClientServer(
                source_name=raw_name,
                normalized_name=norm_name,
                transport="stdio",
                command=argv,
                pass_env=pass_env,
                stripped_env_names=stripped_env_names,
                source_env=source_env,
                dropped_forbidden_env_names=dropped_env,
                floating_warnings=combined_warnings,
            )
        )

    if selected_set:
        missing = [s for s in selected_servers if s.strip().lower() not in matched_selected]
        if missing:
            raise ImportConfigError(f"Requested server(s) not found in '{source_path.name}': {', '.join(missing)}.")

    if not parsed_servers:
        raise ImportConfigError(f"No enabled MCP servers remained to import from '{source_path.name}'.")
    return tuple(parsed_servers), tuple(skipped_disabled)


def _format_inspect_failure(srv: ParsedClientServer, exc: OnboardingError, *, inspected_vars: Sequence[str]) -> str:
    lines = [f"Quarantined inspection failed for '{srv.normalized_name}' (from '{srv.source_name}'): {exc}"]
    if srv.transport == "stdio" and srv.stripped_env_names:
        unpassed = [name for name in srv.stripped_env_names if name not in inspected_vars]
        if unpassed:
            lines.append(
                "Quarantined inspection runs without secrets from the source JSON. If this server needs "
                f"credentials to list tools ({', '.join(unpassed)}), export them and re-run with:"
            )
            lines.append(f"  --allow-env {unpassed[0]}")
            lines.append("Or explicitly inject one variable from the source JSON during inspection only:")
            lines.append(f"  --inspect-with-source-env {unpassed[0]}")
    elif srv.transport == "streamable-http" and srv.bearer_token_env:
        lines.append(
            f"HTTP inspection ran unauthenticated first. Export '{srv.bearer_token_env}' and re-run with "
            f"--allow-env {srv.bearer_token_env}."
        )
    return "\n".join(lines)


def import_client_config(
    source_path: Path,
    *,
    output_path: Path,
    selected_servers: Sequence[str] = (),
    workspace_root: Path = Path("."),
    approve_safe: bool = False,
    allow_env: Sequence[str] = (),
    inspect_with_source_env: Sequence[str] = (),
    timeout_seconds: float = DEFAULT_ONBOARDING_TIMEOUT_SECONDS,
    dry_run: bool = False,
    force: bool = False,
) -> ImportResult:
    """Import, strip secrets from, quarantine-inspect, pin, and emit unified `mellyn.toml`."""
    if not dry_run:
        if is_link_or_junction(output_path) or is_link_or_junction(output_path.parent):
            raise ImportConfigError(f"Refusing symlink or junction output path '{output_path}'.")
        if output_path.exists() and not force:
            raise ImportConfigError(
                f"Output path '{output_path}' already exists; pass --force to overwrite or --output for another path."
            )

    allow_env_vars = _parse_env_var_names(allow_env, flag_name="--allow-env")
    inspect_source_vars = _parse_env_var_names(inspect_with_source_env, flag_name="--inspect-with-source-env")

    parsed_servers, skipped_disabled = parse_client_mcp_config(source_path, selected_servers=selected_servers)

    all_stripped_env: list[str] = []
    all_bearer_envs: list[str] = []
    reports: list[ImportedServerReport] = []
    all_warnings: list[str] = []

    merged_tiers: dict[str, str] = {}
    merged_caps: dict[str, JsonObject] = {}
    server_dicts: list[JsonValue] = []

    for srv in parsed_servers:
        for var_name in srv.stripped_env_names:
            if var_name not in all_stripped_env:
                all_stripped_env.append(var_name)
        if srv.bearer_token_env and srv.bearer_token_env not in all_bearer_envs:
            all_bearer_envs.append(srv.bearer_token_env)

        if srv.transport == "stdio":
            srv_allowed_env = tuple(name for name in allow_env_vars if name not in inspect_source_vars)
            overrides = tuple((name, srv.source_env[name]) for name in inspect_source_vars if name in srv.source_env)
            inspected_vars = tuple(dict.fromkeys([*srv_allowed_env, *(k for k, _ in overrides)]))
            spec = ServerLaunchSpec.from_cli_stdio(
                srv.normalized_name,
                srv.command,
                trusted=False,
                allowed_env_keys=srv_allowed_env,
                explicit_env_overrides=overrides,
                timeout_seconds=timeout_seconds,
            )
        else:
            if srv.url is None:
                raise ImportConfigError(f"Remote server '{srv.normalized_name}' requires a valid URL.")
            use_oauth = (
                srv.oauth if (srv.bearer_token_env is not None and srv.bearer_token_env in allow_env_vars) else None
            )
            inspected_vars = (srv.bearer_token_env,) if use_oauth and srv.bearer_token_env else ()
            spec = ServerLaunchSpec.from_cli_remote(
                srv.normalized_name,
                srv.url,
                trusted=False,
                oauth=use_oauth,
                timeout_seconds=timeout_seconds,
            )

        try:
            proposal = inspect_server(spec)
        except OnboardingError as exc:
            raise ImportConfigError(_format_inspect_failure(srv, exc, inspected_vars=inspected_vars)) from exc

        if approve_safe and not proposal.approve_safe_eligible:
            raise ImportConfigError(
                f"Refusing --approve-safe because server '{srv.normalized_name}' triggered security warnings."
            )

        if approve_safe:
            safe_tiers, safe_caps = derive_safe_policy_entries(
                server_name=srv.normalized_name,
                preset=None,
                tools=proposal.tools,
                warnings=proposal.warnings,
            )
            merged_tiers.update(safe_tiers)
            merged_caps.update(safe_caps)

        srv_warnings = tuple(dict.fromkeys([*srv.floating_warnings, *proposal.warnings]))
        all_warnings.extend(srv_warnings)
        reports.append(ImportedServerReport(server=srv, proposal=proposal, all_warnings=srv_warnings))

        server_dicts.append(
            server_entry_to_dict(
                server_name=srv.normalized_name,
                transport=srv.transport,
                command=srv.command,
                url=srv.url,
                oauth=srv.oauth,
                preset=None,
                trusted=False,
                tools_sha256=proposal.tools_sha256,
                tool_pins=proposal.tool_pins,
                instructions_sha256=proposal.instructions_sha256,
                pass_env=srv.pass_env,
            )
        )

    policy_sec: JsonObject = {
        "protected_paths": [],
        "injection_escalate_threshold": 0.70,
        "injection_deny_threshold": 0.90,
        "deny_on_dlp_secret": True,
        "unpinned_tool_policy": "filter",
    }
    if merged_tiers:
        tiers_obj: JsonObject = dict(merged_tiers.items())
        policy_sec["tool_risk_tiers"] = tiers_obj
    if merged_caps:
        caps_obj: JsonObject = dict(merged_caps.items())
        policy_sec["tool_capabilities"] = caps_obj

    unified_dict: JsonObject = {
        "schema_version": 2,
        "runtime": {
            "mode": "enforce",
            "allow_observe_mode": False,
        },
        "egress": {
            "allowed_domains": [],
            "auto_sync_squid": True,
        },
        "scanner": {
            "canary_tokens": [],
            "block_known_secrets": True,
            "aad_kill_on_leak": True,
            "blocked_patterns": [],
        },
        "policy": policy_sec,
        "servers": server_dicts,
    }

    toml_text = serialize_unified_toml(unified_dict)
    resolved_out = output_path.resolve() if output_path.parent.exists() else output_path
    try:
        parse_unified_dict(
            tomllib.loads(toml_text),
            base_dir=resolved_out.parent,
            config_path=resolved_out,
        )
    except (PolicyLoadError, tomllib.TOMLDecodeError, ValueError) as exc:
        raise ImportConfigError(f"Generated unified config failed self-validation: {exc}") from exc

    wrote_file = False
    if not dry_run:
        write_atomic_text(output_path, toml_text)
        wrote_file = True

    resolved_ws = workspace_root.resolve()
    audit_log_path = resolved_out.parent / "mellyn-audit.jsonl"
    client_snippet: dict[str, object] = {
        "mcpServers": {
            "mellyn": {
                "command": "mellyn",
                "args": [
                    "proxy",
                    "--config",
                    str(resolved_out),
                    "--workspace",
                    str(resolved_ws),
                    "--audit-log",
                    str(audit_log_path),
                ],
            }
        }
    }

    return ImportResult(
        output_path=output_path,
        toml_text=toml_text,
        servers=tuple(reports),
        skipped_disabled=skipped_disabled,
        stripped_env_vars=tuple(all_stripped_env),
        stripped_bearer_envs=tuple(all_bearer_envs),
        warnings=tuple(dict.fromkeys(all_warnings)),
        client_snippet=client_snippet,
        wrote_file=wrote_file,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mellyn import",
        description=(
            "Convert an existing Claude Desktop / Cursor / VS Code MCP JSON file into a pinned "
            "unified mellyn.toml without copying secrets or mutating the source file."
        ),
    )
    parser.add_argument("source", type=Path, help="Path to existing client MCP JSON config")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("mellyn.toml"),
        help="Destination unified mellyn.toml path (default: ./mellyn.toml)",
    )
    parser.add_argument(
        "--server",
        action="append",
        dest="servers",
        default=[],
        help="Import only matching server name(s) (repeatable)",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path("."),
        help="Workspace root used in the printed client snippet (default: current directory)",
    )
    parser.add_argument(
        "--approve-safe",
        action="store_true",
        help="Auto-classify clearly safe read-only / path-confined workspace-write tools (fails closed on warnings)",
    )
    parser.add_argument(
        "--allow-env",
        action="append",
        default=[],
        help="Exported shell variable name to pass during quarantined inspection (repeatable)",
    )
    parser.add_argument(
        "--inspect-with-source-env",
        action="append",
        default=[],
        help=(
            "Explicitly pass one named variable from the source JSON's env during quarantined inspection "
            "(never persisted; repeatable)"
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_ONBOARDING_TIMEOUT_SECONDS,
        help=f"Per-server inspection timeout in seconds (default: {DEFAULT_ONBOARDING_TIMEOUT_SECONDS})",
    )
    parser.add_argument("--dry-run", action="store_true", help="Inspect and render without writing --output")
    parser.add_argument("--force", action="store_true", help="Overwrite --output if it already exists")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    return parser


def _print_human_report(res: ImportResult, *, out: TextIO) -> None:
    action = "Wrote" if res.wrote_file else "Dry-run preview for"
    out.write(f"{action} unified config: {res.output_path} ({len(res.servers)} server(s) pinned)\n")
    for rep in res.servers:
        srv = rep.server
        rename_note = f" (from '{srv.source_name}')" if srv.source_name != srv.normalized_name else ""
        pin_short = rep.proposal.tools_sha256[:12]
        out.write(
            f"  - {srv.normalized_name}{rename_note} [{srv.transport}] "
            f"tools={len(rep.proposal.tools)} pin={pin_short}\n"
        )
    if res.skipped_disabled:
        out.write(f"Skipped disabled server(s): {', '.join(res.skipped_disabled)}\n")
    if res.stripped_env_vars or res.stripped_bearer_envs:
        all_vars = [*res.stripped_env_vars, *res.stripped_bearer_envs]
        out.write("Secrets were stripped and NOT saved to mellyn.toml. Export these variables before running Mellyn:\n")
        for var_name in all_vars:
            out.write(f"  export {var_name}=<your-secret-value>\n")
    if res.warnings:
        out.write("Warnings:\n")
        for warn in res.warnings:
            out.write(f"  - {warn}\n")
    if not res.wrote_file:
        out.write("\nRendered mellyn.toml (not written):\n")
        out.write(res.toml_text)
    out.write("\nReplace your MCP client entry with:\n")
    out.write(json.dumps(res.client_snippet, indent=2, sort_keys=False) + "\n")
    out.write(f"\nVerify readiness anytime with: mellyn doctor --config {res.output_path}\n")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `mellyn import`."""
    parser = _build_parser()
    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    try:
        res = import_client_config(
            args.source,
            output_path=args.output,
            selected_servers=args.servers,
            workspace_root=args.workspace,
            approve_safe=bool(args.approve_safe),
            allow_env=args.allow_env,
            inspect_with_source_env=args.inspect_with_source_env,
            timeout_seconds=float(args.timeout),
            dry_run=bool(args.dry_run),
            force=bool(args.force),
        )
    except (ImportConfigError, OnboardingError, ValueError, OSError) as exc:
        print(f"mellyn import failed: {exc}", file=sys.stderr)
        return 2

    if args.json:
        payload = {
            "output_path": str(res.output_path),
            "wrote_file": res.wrote_file,
            "servers": [
                {
                    "name": rep.server.normalized_name,
                    "source_name": rep.server.source_name,
                    "transport": rep.server.transport,
                    "tool_count": len(rep.proposal.tools),
                    "tools_sha256": rep.proposal.tools_sha256,
                    "pass_env": list(rep.server.pass_env),
                    "bearer_token_env": rep.server.bearer_token_env,
                    "stripped_header_names": list(rep.server.stripped_header_names),
                    "warnings": list(rep.all_warnings),
                }
                for rep in res.servers
            ],
            "skipped_disabled": list(res.skipped_disabled),
            "stripped_env_vars": list(res.stripped_env_vars),
            "stripped_bearer_envs": list(res.stripped_bearer_envs),
            "warnings": list(res.warnings),
            "client_snippet": res.client_snippet,
            "toml_text": res.toml_text if res.wrote_file is False else None,
        }
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
        return 0

    _print_human_report(res, out=sys.stdout)
    return 0


__all__ = [
    "ImportConfigError",
    "ImportResult",
    "ImportedServerReport",
    "ParsedClientServer",
    "import_client_config",
    "main",
    "normalize_server_name",
    "parse_client_mcp_config",
]
