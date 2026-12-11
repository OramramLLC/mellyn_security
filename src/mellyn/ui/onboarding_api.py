"""
Read-only Guided Onboarding & AgBOM Diff API for `mellyn ui`.

Security properties:
- `GET /api/v1/config/servers`: lists configured `[[servers]]` summaries and pins without
  exposing `env` values, OAuth secrets, `command` argv, or host filesystem paths (only the
  config file's base name).
- `POST /api/v1/onboarding/inspect`: accepts ONLY `{"server": "<name>"}` and resolves the
  launch target exclusively from `--config` (`ServerReference`) or the immutable CLI
  `--inspect NAME -- <argv...>` spec. Zero HTTP->argv code paths. Not side-effect free: it
  launches (stdio) or connects to (HTTP) the operator-configured server inside the onboarding
  quarantine, one inspection at a time per process.
- `POST /api/v1/onboarding/preview`: accepts ONLY opaque server-generated `proposal_id` +
  operator options, fails closed on `--approve-safe` when security warnings exist, and
  returns candidate TOML + unified diff + exact terminal CLI command.
- Zero write/apply endpoints (`POST /api/v1/onboarding/apply` does not exist).

Disclosure to the authenticated session (deliberate; the operator reviews what they will pin):
- `inspect` and `preview` responses include the server's full `command` argv (in `proposal` and
  `cli_command`), and `cli_command` includes the absolute `--config` path. Secrets passed as
  command-line arguments are therefore visible in the UI; keep them in `env` instead.
- Error messages from config loading may include the operator-supplied config path.
- `cli_command` is quoted with `shlex.quote` (POSIX shells); review it before pasting into
  PowerShell or cmd.exe.

Stdlib-importable, zero explicit `Any`, zero `typing.cast`, absolute imports only.
"""

from __future__ import annotations

import secrets
import threading
from http import HTTPStatus
from pathlib import Path
from typing import Literal

from mellyn.core.audit_storage import is_link_or_junction
from mellyn.core.normalize import JsonObject, JsonValue
from mellyn.gateway_config import SERVER_NAME
from mellyn.onboarding import (
    DEFAULT_ONBOARDING_TIMEOUT_SECONDS,
    OnboardingError,
    OnboardingProposal,
    OnboardingRenderOptions,
    ServerLaunchSpec,
    ServerReference,
    describe_configured_servers,
    has_configured_server,
    inspect_server,
    normalize_egress_domain_for_onboarding,
    render_proposal,
)

_MAX_PROPOSALS_CACHED = 32
_MAX_WORKSPACE_ROOTS = 32
_MAX_EGRESS_DOMAINS = 64
_MAX_POLICY_ID_CHARS = 64
_MIN_PAYLOAD_BYTES = 1024
_MAX_PAYLOAD_BYTES = 16 * 1024 * 1024
_UNPINNED_POLICIES = frozenset({"filter", "deny", "aad_fire"})

_PREVIEW_ALLOWED_KEYS = frozenset(
    {
        "proposal_id",
        "target_format",
        "approve_safe",
        "workspace_roots",
        "workspace_mcp_server",
        "allowed_egress_domains",
        "unpinned_tool_policy",
        "tool_risk_overrides",
        "tool_allow_overrides",
        "pin_instructions",
        "policy_id",
        "max_payload_bytes",
    }
)


def _has_control_or_nul(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def _parse_preview_options(
    body: JsonObject,
    proposal: OnboardingProposal,
    *,
    config_path: Path | None,
) -> OnboardingRenderOptions:
    unknown = set(body.keys()) - _PREVIEW_ALLOWED_KEYS
    if unknown:
        raise ValueError(f"Unexpected key(s) in onboarding preview request: {', '.join(sorted(unknown))}.")

    raw_format = body.get("target_format", "gateway")
    if raw_format not in ("gateway", "airlock"):
        raise ValueError("Field 'target_format' must be 'gateway' or 'airlock'.")
    target_format: Literal["gateway", "airlock"] = "airlock" if raw_format == "airlock" else "gateway"

    raw_approve = body.get("approve_safe", False)
    if not isinstance(raw_approve, bool):
        raise ValueError("Field 'approve_safe' must be a strict boolean.")
    if raw_approve and not proposal.approve_safe_eligible:
        raise ValueError(
            "Refusing 'approve_safe': server instructions or tool definitions triggered security warnings."
        )

    raw_pin_instr = body.get("pin_instructions", proposal.instructions_sha256 is not None)
    if not isinstance(raw_pin_instr, bool):
        raise ValueError("Field 'pin_instructions' must be a strict boolean.")

    raw_ws_server = body.get("workspace_mcp_server", None)
    if raw_ws_server is not None and not isinstance(raw_ws_server, bool):
        raise ValueError("Field 'workspace_mcp_server' must be a boolean or null.")

    raw_policy_id = body.get("policy_id", "pinned-server")
    if (
        not isinstance(raw_policy_id, str)
        or not raw_policy_id.strip()
        or len(raw_policy_id.strip()) > _MAX_POLICY_ID_CHARS
        or _has_control_or_nul(raw_policy_id)
    ):
        raise ValueError("Field 'policy_id' must be a valid non-empty string.")
    policy_id = raw_policy_id.strip()

    raw_max_bytes = body.get("max_payload_bytes", 65_536)
    if (
        isinstance(raw_max_bytes, bool)
        or not isinstance(raw_max_bytes, int)
        or raw_max_bytes < _MIN_PAYLOAD_BYTES
        or raw_max_bytes > _MAX_PAYLOAD_BYTES
    ):
        raise ValueError(f"Field 'max_payload_bytes' must be between {_MIN_PAYLOAD_BYTES} and {_MAX_PAYLOAD_BYTES}.")

    raw_roots = body.get("workspace_roots", [])
    if not isinstance(raw_roots, list) or len(raw_roots) > _MAX_WORKSPACE_ROOTS:
        raise ValueError("Field 'workspace_roots' must be a bounded list of paths.")
    workspace_roots: list[str] = []
    for item in raw_roots:
        if not isinstance(item, str) or not item.strip() or _has_control_or_nul(item):
            raise ValueError("Each entry in 'workspace_roots' must be a clean non-empty path string.")
        workspace_roots.append(item.strip())

    raw_domains = body.get("allowed_egress_domains", [])
    if not isinstance(raw_domains, list) or len(raw_domains) > _MAX_EGRESS_DOMAINS:
        raise ValueError("Field 'allowed_egress_domains' must be a bounded list of domain names.")
    allowed_domains: list[str] = []
    for dom in raw_domains:
        if not isinstance(dom, str) or not dom.strip():
            raise ValueError("Each entry in 'allowed_egress_domains' must be a non-empty hostname string.")
        allowed_domains.append(normalize_egress_domain_for_onboarding(dom))

    raw_unpinned = body.get("unpinned_tool_policy", None)
    unpinned_policy: Literal["filter", "deny", "aad_fire"] | None = None
    if raw_unpinned is not None:
        if raw_unpinned not in _UNPINNED_POLICIES:
            raise ValueError("Field 'unpinned_tool_policy' must be 'filter', 'deny', or 'aad_fire'.")
        if raw_unpinned == "deny":
            unpinned_policy = "deny"
        elif raw_unpinned == "aad_fire":
            unpinned_policy = "aad_fire"
        else:
            unpinned_policy = "filter"

    known_tools = set(proposal.tool_pins.keys())
    raw_risks = body.get("tool_risk_overrides", {})
    if not isinstance(raw_risks, dict):
        raise ValueError("Field 'tool_risk_overrides' must be a JSON object.")
    risk_overrides: dict[str, Literal["low", "medium", "high"]] = {}
    for tool_name, tier in raw_risks.items():
        if tool_name not in known_tools:
            raise ValueError(f"Unknown tool {tool_name!r} in 'tool_risk_overrides'.")
        if tier == "low":
            risk_overrides[tool_name] = "low"
        elif tier == "medium":
            risk_overrides[tool_name] = "medium"
        elif tier == "high":
            risk_overrides[tool_name] = "high"
        else:
            raise ValueError(f"Invalid risk tier {tier!r} for tool {tool_name!r}.")

    raw_allows = body.get("tool_allow_overrides", {})
    if not isinstance(raw_allows, dict):
        raise ValueError("Field 'tool_allow_overrides' must be a JSON object.")
    allow_overrides: dict[str, bool] = {}
    for tool_name, allowed in raw_allows.items():
        if tool_name not in known_tools:
            raise ValueError(f"Unknown tool {tool_name!r} in 'tool_allow_overrides'.")
        if not isinstance(allowed, bool):
            raise ValueError(f"Allow override for tool {tool_name!r} must be a strict boolean.")
        allow_overrides[tool_name] = allowed

    return OnboardingRenderOptions(
        target_format=target_format,
        approve_safe=raw_approve,
        config_path=config_path if target_format == "gateway" else None,
        policy_id=policy_id,
        max_payload_bytes=raw_max_bytes,
        workspace_roots=tuple(workspace_roots),
        workspace_mcp_server=raw_ws_server,
        allowed_egress_domains=tuple(allowed_domains),
        unpinned_tool_policy=unpinned_policy,
        tool_risk_overrides=risk_overrides,
        tool_allow_overrides=allow_overrides,
        pin_instructions=raw_pin_instr,
    )


class OnboardingApiService:
    """Read-only HTTP API adapter backed by `mellyn.onboarding`."""

    def __init__(
        self,
        *,
        config_path: Path | None = None,
        session_launch_spec: ServerLaunchSpec | None = None,
        inspection_timeout_seconds: float = DEFAULT_ONBOARDING_TIMEOUT_SECONDS,
    ) -> None:
        if config_path is not None:
            if is_link_or_junction(config_path) or is_link_or_junction(config_path.parent):
                raise OnboardingError(f"Refusing symlink or junction config path '{config_path}'.")
            resolved_cfg: Path | None = config_path.resolve()
        else:
            resolved_cfg = None
        self._config_path = resolved_cfg
        self._session_launch_spec = session_launch_spec
        self._timeout_seconds = float(inspection_timeout_seconds)
        self._lock = threading.Lock()
        self._proposals: dict[str, tuple[OnboardingProposal, str]] = {}
        self._proposal_order: list[str] = []

    def _store_proposal(self, proposal: OnboardingProposal, source: str) -> str:
        proposal_id = f"prop_{secrets.token_hex(8)}"
        with self._lock:
            self._proposals[proposal_id] = (proposal, source)
            self._proposal_order.append(proposal_id)
            while len(self._proposal_order) > _MAX_PROPOSALS_CACHED:
                oldest = self._proposal_order.pop(0)
                self._proposals.pop(oldest, None)
        return proposal_id

    def _get_proposal(self, proposal_id: str) -> tuple[OnboardingProposal, str] | None:
        with self._lock:
            return self._proposals.get(proposal_id)

    def handle_request(self, method: str, path: str, body: JsonObject) -> tuple[int, JsonObject] | None:
        """Dispatch Pass 7 read-only onboarding routes; returns `None` for unmatched routes."""
        if method == "GET" and path == "/api/v1/config/servers":
            return self._handle_list_servers()
        if method == "POST" and path == "/api/v1/onboarding/inspect":
            return self._handle_inspect(body)
        if method == "POST" and path == "/api/v1/onboarding/preview":
            return self._handle_preview(body)
        return None

    def _handle_list_servers(self) -> tuple[int, JsonObject]:
        if self._config_path is not None:
            try:
                summary = describe_configured_servers(self._config_path)
            except OnboardingError as exc:
                return int(HTTPStatus.BAD_REQUEST), {"error": str(exc)}
        else:
            summary = {
                "config_configured": False,
                "config_name": None,
                "servers": [],
                "defaults": {
                    "allowed_egress_domains": [],
                    "unpinned_tool_policy": "filter",
                    "workspace_mcp_servers": [],
                },
            }

        servers_raw = summary.get("servers")
        servers_list: list[JsonValue] = list(servers_raw) if isinstance(servers_raw, list) else []
        if self._session_launch_spec is not None:
            spec = self._session_launch_spec
            servers_list = [
                srv for srv in servers_list if not (isinstance(srv, dict) and srv.get("name") == spec.server_name)
            ]
            servers_list.insert(
                0,
                {
                    "name": spec.server_name,
                    "transport": spec.transport,
                    "preset": spec.preset,
                    "trusted": bool(spec.trusted),
                    "workspace": bool(spec.workspace),
                    "source": "cli_session",
                    "ephemeral": True,
                    "has_tools_pin": False,
                    "tools_sha256": None,
                    "instructions_sha256": None,
                    "tool_pins": {},
                    "pinned_tool_count": 0,
                },
            )
            summary["servers"] = servers_list
        return int(HTTPStatus.OK), summary

    def _handle_inspect(self, body: JsonObject) -> tuple[int, JsonObject]:
        if set(body.keys()) != {"server"}:
            return int(HTTPStatus.BAD_REQUEST), {"error": "Inspection request must contain exact key {'server'}."}
        server_name = body["server"]
        if not isinstance(server_name, str) or not SERVER_NAME.fullmatch(server_name):
            return int(HTTPStatus.BAD_REQUEST), {
                "error": "Field 'server' must be a valid server name (lowercase letters, digits, hyphens)."
            }

        target: ServerLaunchSpec | ServerReference
        source: str
        if self._session_launch_spec is not None and server_name == self._session_launch_spec.server_name:
            target = self._session_launch_spec
            source = "cli_session"
        elif self._config_path is not None:
            try:
                found = has_configured_server(self._config_path, server_name)
            except OnboardingError as exc:
                return int(HTTPStatus.BAD_REQUEST), {"error": str(exc)}
            if not found:
                return int(HTTPStatus.NOT_FOUND), {"error": f"Server '{server_name}' is not configured."}
            target = ServerReference(
                config_path=self._config_path,
                server_name=server_name,
                timeout_seconds=self._timeout_seconds,
            )
            source = "config"
        else:
            return int(HTTPStatus.NOT_FOUND), {"error": f"Server '{server_name}' is not configured."}

        try:
            proposal = inspect_server(target, non_blocking=True)
        except OnboardingError as exc:
            msg = str(exc)
            if "already in progress" in msg.lower():
                return int(HTTPStatus.TOO_MANY_REQUESTS), {"error": msg}
            return int(HTTPStatus.BAD_GATEWAY), {"error": msg}

        proposal_id = self._store_proposal(proposal, source)
        return int(HTTPStatus.OK), {
            "proposal_id": proposal_id,
            "source": source,
            "proposal": proposal.to_dict(),
        }

    def _handle_preview(self, body: JsonObject) -> tuple[int, JsonObject]:
        proposal_id = body.get("proposal_id")
        if not isinstance(proposal_id, str) or not proposal_id.startswith("prop_"):
            return int(HTTPStatus.BAD_REQUEST), {"error": "Field 'proposal_id' is required and must be a valid ID."}

        cached = self._get_proposal(proposal_id)
        if cached is None:
            return int(HTTPStatus.NOT_FOUND), {"error": f"Unknown or expired onboarding proposal '{proposal_id}'."}
        proposal, source = cached

        try:
            options = _parse_preview_options(body, proposal, config_path=self._config_path)
            rendered = render_proposal(proposal, options)
        except (OnboardingError, ValueError, ModuleNotFoundError, ImportError) as exc:
            return int(HTTPStatus.BAD_REQUEST), {"error": str(exc)}

        warnings_list: list[JsonValue] = list(proposal.warnings)
        resp: JsonObject = {
            "proposal_id": proposal_id,
            "source": source,
            "server_name": proposal.server_name,
            "approve_safe_eligible": proposal.approve_safe_eligible,
            "warnings": warnings_list,
        }
        resp.update(rendered.to_dict())
        return int(HTTPStatus.OK), resp


__all__ = ["OnboardingApiService"]
