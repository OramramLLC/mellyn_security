"""
Guided AgBOM pinning CLI (`mellyn pin`) for unified `mellyn.toml` (`schema_version = 2`) deployments.

Delegates quarantined inspection, diffing, TOML rendering, and atomic writes to `mellyn.onboarding`
while preserving existing `mellyn.pin_gateway` symbols and CLI exit codes.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from mellyn.core.agbom import format_capability_diff, has_security_warnings
from mellyn.core.audit_storage import is_link_or_junction as _is_link_or_junction
from mellyn.core.audit_storage import write_atomic_text
from mellyn.core.normalize import JsonObject, as_json_object
from mellyn.oauth_client import OAuthClientConfig
from mellyn.onboarding import (
    DEFAULT_ONBOARDING_TIMEOUT_SECONDS,
    OnboardingError,
    OnboardingProposal,
    OnboardingRenderOptions,
    ServerLaunchSpec,
    apply_proposal,
    build_quarantine_env,
    build_starter_unified_dict,
    derive_safe_policy_entries,
    emit_server_block,
    inspect_server,
    oauth_to_dict,
    render_proposal,
    serialize_unified_toml,
    server_entry_to_dict,
    splice_server_block,
)
from mellyn.policy import SMB_SERVER_PRESETS
from mellyn.policy_loader import PolicyLoadError
from mellyn.safe_http import OAuthError
from mellyn.unified_config import load_unified_config

DEFAULT_PIN_TIMEOUT_SECONDS = DEFAULT_ONBOARDING_TIMEOUT_SECONDS


class GatewayPinError(RuntimeError):
    """Raised fail-closed when a downstream MCP server or unified config cannot be safely pinned."""


@dataclass(frozen=True)
class GatewayPinResult:
    """Structured result from inspecting and hashing a downstream MCP server's `tools/list`."""

    server_name: str
    command: tuple[str, ...] = ()
    preset: str | None = None
    trusted: bool = False
    tools: tuple[dict[str, Any], ...] = ()
    tools_sha256: str = ""
    tool_pins: Mapping[str, str] = field(default_factory=dict)
    instructions_sha256: str | None = None
    warnings: tuple[str, ...] = ()
    transport: Literal["stdio", "streamable-http"] = "stdio"
    url: str | None = None
    oauth: OAuthClientConfig | None = None
    pass_env: tuple[str, ...] = ()


def build_pin_env(allowed_env_keys: Sequence[str] = ()) -> dict[str, str]:
    """
    Build an explicit minimal environment for `mellyn pin`.

    Copies only minimal platform keys plus explicitly allowed variable names, rejecting empty/malformed
    names and refusing any `MELLYN_*` or retired-prefix variables.
    """
    try:
        return build_quarantine_env(allowed_env_keys)
    except OnboardingError as exc:
        raise GatewayPinError(str(exc)) from exc


def _proposal_to_pin_result(proposal: OnboardingProposal) -> GatewayPinResult:
    return GatewayPinResult(
        server_name=proposal.server_name,
        command=proposal.command,
        preset=proposal.preset,
        trusted=proposal.trusted,
        tools=tuple(dict(t) for t in proposal.tools),
        tools_sha256=proposal.tools_sha256,
        tool_pins=dict(proposal.tool_pins),
        instructions_sha256=proposal.instructions_sha256,
        warnings=proposal.warnings,
        transport=proposal.transport,
        url=proposal.url,
        oauth=proposal.oauth,
        pass_env=proposal.pass_env,
    )


def _pin_result_to_proposal(result: GatewayPinResult) -> OnboardingProposal:
    raw_tools: tuple[JsonObject, ...] = tuple(as_json_object(t) for t in result.tools)
    return OnboardingProposal(
        server_name=result.server_name,
        transport=result.transport,
        command=result.command,
        url=result.url,
        oauth=result.oauth,
        preset=result.preset,
        trusted=result.trusted,
        tools=raw_tools,
        tool_pins=dict(result.tool_pins),
        tools_sha256=result.tools_sha256,
        instructions_sha256=result.instructions_sha256,
        warnings=result.warnings,
        approve_safe_eligible=not has_security_warnings(result.warnings),
        pass_env=result.pass_env,
    )


def inspect_gateway_server(
    name: str,
    command: Sequence[str],
    *,
    preset: str | None = None,
    trusted: bool | None = None,
    allowed_env_keys: Sequence[str] = (),
    timeout_seconds: float = DEFAULT_PIN_TIMEOUT_SECONDS,
    cwd: Path | None = None,
) -> GatewayPinResult:
    """
    Launch `command` briefly inside a quarantined minimal environment, run `initialize` and strict paginated
    `tools/list`, kill the child immediately, and compute the canonical `tools_sha256` digest.
    """
    try:
        proposal = inspect_server(
            ServerLaunchSpec.from_cli_stdio(
                name,
                command,
                preset=preset,
                trusted=trusted,
                allowed_env_keys=allowed_env_keys,
                timeout_seconds=timeout_seconds,
                cwd=cwd,
            )
        )
    except OnboardingError as exc:
        raise GatewayPinError(str(exc)) from exc
    return _proposal_to_pin_result(proposal)


def inspect_remote_gateway_server(
    name: str,
    url: str,
    *,
    preset: str | None = None,
    trusted: bool | None = None,
    oauth: OAuthClientConfig | None = None,
    allowed_domains: frozenset[str] | None = None,
    timeout_seconds: float = DEFAULT_PIN_TIMEOUT_SECONDS,
    _allow_loopback_http: bool = False,
) -> GatewayPinResult:
    """
    Connect briefly to a remote `streamable-http` MCP server (with optional OAuth 2.1), run `initialize`
    and strict paginated `tools/list`, terminate the remote session cleanly, and compute `tools_sha256`.
    """
    try:
        proposal = inspect_server(
            ServerLaunchSpec.from_cli_remote(
                name,
                url,
                preset=preset,
                trusted=trusted,
                oauth=oauth,
                allowed_domains=allowed_domains,
                timeout_seconds=timeout_seconds,
                allow_loopback_http=_allow_loopback_http,
            )
        )
    except OnboardingError as exc:
        raise GatewayPinError(str(exc)) from exc
    return _proposal_to_pin_result(proposal)


def _oauth_dict(oauth: OAuthClientConfig) -> dict[str, Any]:
    return dict(oauth_to_dict(oauth))


def _server_entry_dict(result: GatewayPinResult) -> dict[str, Any]:
    try:
        return dict(
            server_entry_to_dict(
                server_name=result.server_name,
                transport=result.transport,
                command=result.command,
                url=result.url,
                oauth=result.oauth,
                preset=result.preset,
                trusted=result.trusted,
                tools_sha256=result.tools_sha256,
                tool_pins=result.tool_pins,
                instructions_sha256=result.instructions_sha256,
                pass_env=result.pass_env if result.transport == "stdio" else (),
            )
        )
    except OnboardingError as exc:
        raise GatewayPinError(str(exc)) from exc


def render_server_block(result: GatewayPinResult) -> str:
    """Render a standalone `[[servers]]` TOML block ready for inclusion in `mellyn.toml`."""
    lines: list[str] = []
    emit_server_block(lines, _server_entry_dict(result))
    return "\n".join(lines).rstrip() + "\n"


def _serialize_unified_toml(data: Mapping[str, Any]) -> str:
    """Deterministically serialize a `schema_version = 2` `mellyn.toml` dictionary."""
    try:
        return serialize_unified_toml(as_json_object(data))
    except OnboardingError as exc:
        raise GatewayPinError(str(exc)) from exc


def _derive_safe_policy_entries(result: GatewayPinResult) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    """
    Fail closed if any security warning exists; otherwise infer conservative LOW/MEDIUM policy mappings
    for safe read-only and path-guarded workspace-write tools not already provided by `result.preset`.
    """
    try:
        raw_tools = [as_json_object(t) for t in result.tools]
        tiers, caps = derive_safe_policy_entries(
            server_name=result.server_name,
            preset=result.preset,
            tools=raw_tools,
            warnings=result.warnings,
        )
        return tiers, {k: dict(v) for k, v in caps.items()}
    except OnboardingError as exc:
        raise GatewayPinError(str(exc)) from exc


def _starter_unified_dict(result: GatewayPinResult, *, approve_safe: bool = False) -> dict[str, Any]:
    try:
        raw_tools = [as_json_object(t) for t in result.tools]
        return dict(
            build_starter_unified_dict(
                server_entry=_server_entry_dict(result),
                server_name=result.server_name,
                preset=result.preset,
                tools=raw_tools,
                warnings=result.warnings,
                approve_safe=approve_safe,
            )
        )
    except OnboardingError as exc:
        raise GatewayPinError(str(exc)) from exc


def upsert_server_in_unified_toml(config_path: Path, result: GatewayPinResult, *, approve_safe: bool = False) -> str:
    """
    Create or update a `[[servers]]` entry inside a `schema_version = 2` `mellyn.toml`.

    Existing v1 files, symlinks, directories, and invalid TOML documents fail closed without modification.
    Round-trip validates rendered TOML through `parse_unified_dict` before writing.
    """
    try:
        if _is_link_or_junction(config_path) or _is_link_or_junction(config_path.parent):
            raise GatewayPinError(f"Refusing symlink config path '{config_path}'.")
    except OSError as exc:
        raise GatewayPinError(f"Unable to inspect config path '{config_path}': {exc}") from exc

    try:
        proposal = _pin_result_to_proposal(result)
        rendered = render_proposal(
            proposal,
            OnboardingRenderOptions(
                target_format="gateway",
                approve_safe=approve_safe,
                config_path=config_path,
                pin_instructions=bool(result.instructions_sha256),
            ),
            splice_fn=_splice_server_block,
        )
        apply_proposal(
            proposal,
            rendered,
            config_path,
            approve_safe=approve_safe,
            link_checker=_is_link_or_junction,
        )
        return rendered.toml_text
    except OnboardingError as exc:
        raise GatewayPinError(str(exc)) from exc


def _splice_server_block(text: str, server_name: str, block: str) -> str:
    """
    Replace the `[[servers]]` block named `server_name` with `block`, or append `block`, leaving all other text as is.
    """
    return splice_server_block(text, server_name, block)


def _write_atomic(path: Path, text: str) -> Path:
    """Write `text` to `path` via an exclusive non-symlink temporary file in the same folder."""
    try:
        return write_atomic_text(path, text, link_checker=_is_link_or_junction)
    except OSError as exc:
        raise GatewayPinError(f"Could not write '{path}': {exc}") from exc


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mellyn pin",
        description="Inspect a downstream MCP server in isolation and pin its AgBOM SHA-256 digest into mellyn.toml.",
    )
    parser.add_argument("--name", required=True, help="Gateway server identifier (lowercase, digits, single hyphens)")
    parser.add_argument(
        "--preset",
        default=None,
        help=f"Optional curated SMB preset ({', '.join(sorted(SMB_SERVER_PRESETS))})",
    )
    parser.add_argument("--config", type=Path, default=None, help="Target unified mellyn.toml file to create/update")
    trust_grp = parser.add_mutually_exclusive_group()
    trust_grp.add_argument(
        "--trusted",
        dest="trusted",
        action="store_true",
        default=None,
        help="Mark server as trusted (tool descriptions and responses skip auto-tainting)",
    )
    trust_grp.add_argument(
        "--untrusted",
        dest="trusted",
        action="store_false",
        help="Mark server as untrusted (default unless preset sets trusted = true)",
    )
    parser.add_argument(
        "--allow-env",
        action="append",
        dest="allow_env",
        default=[],
        help="Explicitly allow an environment variable name when launching command (repeatable or comma-separated)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_PIN_TIMEOUT_SECONDS,
        help=f"Overall inspection timeout in seconds (default: {DEFAULT_PIN_TIMEOUT_SECONDS})",
    )
    parser.add_argument("--cwd", type=Path, default=None, help="Working directory for spawning the MCP server")
    parser.add_argument("--url", default=None, help="Remote Streamable HTTP MCP server URL (https://...)")
    parser.add_argument(
        "--oauth-flow",
        choices=("client_credentials", "pkce", "bearer_env"),
        default=None,
        help="OAuth 2.1 flow for remote Streamable HTTP MCP servers",
    )
    parser.add_argument(
        "--oauth-as",
        action="append",
        dest="oauth_as",
        default=[],
        help="Policy-pinned OAuth Authorization Server issuer URL (repeatable or comma-separated)",
    )
    parser.add_argument(
        "--bearer-token-env",
        default=None,
        help="Environment variable name holding a pre-provisioned bearer token (for --oauth-flow bearer_env)",
    )
    parser.add_argument("--client-id", default=None, help="Static OAuth client_id")
    parser.add_argument("--client-id-env", default=None, help="Environment variable name holding OAuth client_id")
    parser.add_argument(
        "--client-secret-env",
        default=None,
        help="Environment variable name holding OAuth client_secret",
    )
    parser.add_argument(
        "--scope",
        action="append",
        dest="scopes",
        default=[],
        help="OAuth scope to request (repeatable or comma-separated)",
    )
    parser.add_argument(
        "--approve-safe",
        action="store_true",
        help="Auto-map non-suspicious read-only (LOW) and path-guarded workspace-write (MEDIUM) tools into mellyn.toml",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON pin output")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Downstream MCP server command argv (after `--`)")
    return parser


def _split_csv_list(raw_entries: Sequence[str]) -> tuple[str, ...]:
    items: list[str] = []
    for raw in raw_entries:
        for part in raw.split(","):
            clean = part.strip()
            if clean:
                items.append(clean)
    return tuple(items)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for guided `mellyn pin` into unified `mellyn.toml`."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 0

    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]

    oauth_as = _split_csv_list(args.oauth_as)
    oauth_scopes = _split_csv_list(args.scopes)
    has_oauth_flags = any(
        [
            args.oauth_flow,
            oauth_as,
            args.bearer_token_env,
            args.client_id,
            args.client_id_env,
            args.client_secret_env,
            oauth_scopes,
        ]
    )

    if args.url is not None and cmd:
        print("mellyn pin failed: specify either --url or a stdio command after `--`, not both.", file=sys.stderr)
        return 2

    if args.url is None:
        if has_oauth_flags:
            print("mellyn pin failed: --oauth-* flags require --url (streamable-http transport).", file=sys.stderr)
            return 2
        if not cmd:
            print("mellyn pin failed: downstream MCP server command or --url is required.", file=sys.stderr)
            return 2
    else:
        if args.cwd is not None or args.allow_env:
            print("mellyn pin failed: --cwd and --allow-env apply only to local stdio commands.", file=sys.stderr)
            return 2
        if has_oauth_flags and args.oauth_flow is None:
            print("mellyn pin failed: --oauth-flow is required when passing OAuth flags.", file=sys.stderr)
            return 2

    try:
        if args.url is not None:
            oauth_cfg: OAuthClientConfig | None = None
            if args.oauth_flow is not None:
                oauth_cfg = OAuthClientConfig(
                    flow=args.oauth_flow,
                    allowed_authorization_servers=oauth_as,
                    client_id=args.client_id,
                    client_id_env=args.client_id_env,
                    client_secret_env=args.client_secret_env,
                    bearer_token_env=args.bearer_token_env,
                    scopes=oauth_scopes,
                )
            result = inspect_remote_gateway_server(
                args.name,
                args.url,
                preset=args.preset,
                trusted=args.trusted,
                oauth=oauth_cfg,
                timeout_seconds=args.timeout,
            )
        else:
            result = inspect_gateway_server(
                args.name,
                cmd,
                preset=args.preset,
                trusted=args.trusted,
                allowed_env_keys=args.allow_env,
                timeout_seconds=args.timeout,
                cwd=args.cwd,
            )
        existing_pins: dict[str, str] | None = None
        if args.config is not None and args.config.is_file() and not _is_link_or_junction(args.config):
            try:
                existing_cfg = load_unified_config(args.config)
                existing_pins = dict(existing_cfg.policy.pinned_per_tool_hashes.get(args.name, {})) or None
            except (PolicyLoadError, OSError, ValueError):
                existing_pins = None
        for warning in result.warnings:
            print(warning, file=sys.stderr)
        if args.config is not None:
            upsert_server_in_unified_toml(args.config, result, approve_safe=bool(args.approve_safe))
    except (GatewayPinError, PolicyLoadError, OAuthError, ValueError, OSError, RuntimeError) as exc:
        print(f"mellyn pin failed (fail-closed): {exc}", file=sys.stderr)
        return 2

    if args.json:
        payload: dict[str, Any] = {
            "server_name": result.server_name,
            "transport": result.transport,
            "command": list(result.command),
            "url": result.url,
            "preset": result.preset,
            "trusted": result.trusted,
            "pass_env": list(result.pass_env),
            "tools_count": len(result.tools),
            "tools_sha256": result.tools_sha256,
            "tool_pins": dict(result.tool_pins),
            "warnings": list(result.warnings),
            "config_path": str(args.config) if args.config is not None else None,
        }
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        print(
            f"Pinned MCP server '{result.server_name}' ({result.transport}, {len(result.tools)} tools, "
            f"trusted={str(result.trusted).lower()}, tools_sha256={result.tools_sha256})"
        )
        print(
            format_capability_diff(
                [as_json_object(t) for t in result.tools],
                server_name=result.server_name,
                existing_pins=existing_pins,
            )
        )
        if args.config is not None:
            print(f"Updated unified config: {args.config}")
        else:
            print("\nAdd this entry to config/mellyn.toml:\n")
            sys.stdout.write(render_server_block(result))
    return 0


__all__ = [
    "DEFAULT_PIN_TIMEOUT_SECONDS",
    "GatewayPinError",
    "GatewayPinResult",
    "build_pin_env",
    "inspect_gateway_server",
    "inspect_remote_gateway_server",
    "main",
    "render_server_block",
    "upsert_server_in_unified_toml",
]


if __name__ == "__main__":
    raise SystemExit(main())
