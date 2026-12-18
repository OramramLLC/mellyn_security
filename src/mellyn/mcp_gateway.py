"""
MCP JSON-RPC 2.0 Security Gateway CLI entrypoint, composition root, and facade for Mellyn Security.

Delegates JSON-RPC framing/wire validation to `mellyn.gateway_protocol`, isolated stdio child transports to
`mellyn.stdio_downstream`, and multi-server routing/policy enforcement to `mellyn.gateway_router`.

Usage:
    python -m mellyn.mcp_gateway --config config/mellyn-gateway.example.toml \
        --workspace . --audit-log mellyn-audit.jsonl [--approval-port 8765]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import IO, Any, BinaryIO, Literal, TextIO

from mellyn.approvals import ApprovalHTTPServer, PendingApprovals, validate_operator_goal
from mellyn.audit import AuditChainError, AuditLogger, LedgerHandle
from mellyn.authorizer import Authorizer as Authorizer
from mellyn.core.audit_signing import (
    AUDIT_CHECKPOINT_PATH_ENV,
    AUDIT_SEAL_ON_CLOSE_ENV,
    FileCheckpointStore,
    load_hmac_signer_from_env,
    load_ledger_key_migration_from_env,
)
from mellyn.core.budgets import validate_operator_session_id
from mellyn.core.strict_input import StrictJsonError, strict_json_loads
from mellyn.credentials import CredentialConfig, CredentialConfigError, Role
from mellyn.egress import WorkspaceConfigError, check_workspace_root
from mellyn.egress.guards import OwnedFile
from mellyn.gateway_protocol import (
    AAD_EXIT_CODE as AAD_EXIT_CODE,
)
from mellyn.gateway_protocol import (
    DEFAULT_MAX_INBOX_BYTES as DEFAULT_MAX_INBOX_BYTES,
)
from mellyn.gateway_protocol import (
    DEFAULT_MAX_INBOX_MESSAGES as DEFAULT_MAX_INBOX_MESSAGES,
)
from mellyn.gateway_protocol import (
    FORWARDED_SERVER_NOTIFICATIONS as FORWARDED_SERVER_NOTIFICATIONS,
)
from mellyn.gateway_protocol import (
    GATEWAY_INFO as GATEWAY_INFO,
)
from mellyn.gateway_protocol import (
    INIT_TIMEOUT_SECONDS as INIT_TIMEOUT_SECONDS,
)
from mellyn.gateway_protocol import (
    JSONRPC_INTERNAL_ERROR as JSONRPC_INTERNAL_ERROR,
)
from mellyn.gateway_protocol import (
    JSONRPC_INVALID_PARAMS as JSONRPC_INVALID_PARAMS,
)
from mellyn.gateway_protocol import (
    JSONRPC_INVALID_REQUEST as JSONRPC_INVALID_REQUEST,
)
from mellyn.gateway_protocol import (
    JSONRPC_METHOD_NOT_FOUND as JSONRPC_METHOD_NOT_FOUND,
)
from mellyn.gateway_protocol import (
    JSONRPC_PARSE_ERROR as JSONRPC_PARSE_ERROR,
)
from mellyn.gateway_protocol import (
    MAX_ARGUMENTS_BYTES as MAX_ARGUMENTS_BYTES,
)
from mellyn.gateway_protocol import (
    MAX_LIST_PAGES as MAX_LIST_PAGES,
)
from mellyn.gateway_protocol import (
    MELLYN_AAD_CONTAINED as MELLYN_AAD_CONTAINED,
)
from mellyn.gateway_protocol import (
    MELLYN_APPROVAL_REQUIRED as MELLYN_APPROVAL_REQUIRED,
)
from mellyn.gateway_protocol import (
    MELLYN_POLICY_DENIED as MELLYN_POLICY_DENIED,
)
from mellyn.gateway_protocol import (
    TOOL_SEPARATOR as TOOL_SEPARATOR,
)
from mellyn.gateway_protocol import (
    Downstream as Downstream,
)
from mellyn.gateway_protocol import (
    _jsonrpc_error as _jsonrpc_error,
)
from mellyn.gateway_protocol import (
    _local_downstream_error as _local_downstream_error,
)
from mellyn.gateway_protocol import (
    _valid_request_id as _valid_request_id,
)
from mellyn.gateway_protocol import (
    compute_tools_hash as compute_tools_hash,
)
from mellyn.gateway_protocol import (
    fetch_tools_strict as fetch_tools_strict,
)
from mellyn.gateway_protocol import (
    initialize_downstream as initialize_downstream,
)
from mellyn.gateway_protocol import (
    iter_bounded_frames as iter_bounded_frames,
)
from mellyn.gateway_router import MCPGateway as MCPGateway
from mellyn.http_downstream import StreamableHttpDownstream as StreamableHttpDownstream
from mellyn.legacy_env import LegacyConfigError, check_no_legacy_env
from mellyn.models import (
    DOWNSTREAM_ERROR as DOWNSTREAM_ERROR,
)
from mellyn.models import (
    MAX_LINE_BYTES,
)
from mellyn.models import (
    GatewayLocalError as GatewayLocalError,
)
from mellyn.policy_loader import PolicyLoadError
from mellyn.safe_http import OAuthError
from mellyn.state_store import SqliteStateStore, StateStoreError
from mellyn.stdio_downstream import (
    DEFAULT_DOWNSTREAM_ENV_ALLOWLIST as DEFAULT_DOWNSTREAM_ENV_ALLOWLIST,
)
from mellyn.stdio_downstream import (
    SECRET_ENV_PREFIXES as SECRET_ENV_PREFIXES,
)
from mellyn.stdio_downstream import (
    StdioDownstream as StdioDownstream,
)
from mellyn.stdio_downstream import (
    _BoundedInbox as _BoundedInbox,
)
from mellyn.stdio_downstream import (
    downstream_environment as downstream_environment,
)
from mellyn.unified_config import load_mellyn_config


def _resolve_posix_account(spec: str) -> tuple[int, int, str, str]:
    """Return `(uid, gid, username, home_dir)` for a POSIX account name or numeric UID."""
    if sys.platform == "win32":  # `sys.platform`, not `os.name`, so mypy checks each platform's branch
        raise RuntimeError("POSIX account lookup requires a POSIX platform.")
    import pwd

    pw = pwd.getpwuid(int(spec)) if spec.isdigit() else pwd.getpwnam(spec)
    return pw.pw_uid, pw.pw_gid, pw.pw_name, pw.pw_dir


def check_privilege_separation(
    *, running_as_root: bool, is_pid1: bool, gateway_user: str | None, downstream_user: str | None
) -> None:
    """
    Refuse configurations that would leave the gateway, or its MCP servers, running with root's privileges.

    Started as root, the gateway must be told both users: MCP servers run as `downstream_user` and the gateway
    drops to `gateway_user` for good. Without them it would run its whole life as root (with CAP_SETUID in the
    container), or hand root to every MCP server it launches. Switching users needs a root start, so naming
    users while not root is refused too, with a clear message rather than a failed spawn later.

    With separate users the gateway must also be PID 1 of its PID namespace (the container's main process, no
    `init`). After the drop it may not signal its MCP servers, and Linux applies the same permission check to the
    parent-death signal, so neither the gateway nor PR_SET_PDEATHSIG can stop a server that ignores stdin EOF.
    What does stop it is the kernel killing every process in the namespace when PID 1 exits.
    """
    if running_as_root and (gateway_user is None or downstream_user is None):
        raise RuntimeError(
            "The gateway is running as root: pass both --gateway-user and --downstream-user so it drops privileges "
            "and MCP servers run as a separate user (or start it as an unprivileged user without either flag)."
        )
    if not running_as_root and (gateway_user is not None or downstream_user is not None):
        raise RuntimeError("--gateway-user and --downstream-user need the gateway to start as root to switch users.")
    if (gateway_user is None) != (downstream_user is None):
        raise RuntimeError("--gateway-user and --downstream-user must be given together.")
    for flag, user_val in (("--gateway-user", gateway_user), ("--downstream-user", downstream_user)):
        if user_val is not None and user_val.strip().lower() in ("0", "root"):
            raise RuntimeError(f"{flag} must identify a non-root account (UID != 0).")
    if downstream_user is not None and not is_pid1:
        raise RuntimeError(
            "--downstream-user needs the gateway to be PID 1 (the container's main process, without `init`): once "
            "it drops privileges it cannot signal its MCP servers, so only the end of the PID namespace stops them."
        )


def _drop_gateway_privileges(gateway_user: str) -> None:
    """
    Permanently set real, effective, and saved UID/GID (and clear supplementary groups) to `gateway_user`.
    Transitioning from UID 0 on Linux clears permitted and effective capabilities (`CAP_SETUID`, `CAP_SETGID`).
    """
    if sys.platform == "win32" or sys.platform == "darwin":  # macOS has no setresuid()/setresgid()
        raise RuntimeError("--gateway-user privilege separation requires a POSIX platform with setresuid().")
    uid, gid, uname, home = _resolve_posix_account(gateway_user)
    if os.geteuid() == uid and os.getuid() == uid and os.getegid() == gid and os.getgid() == gid:
        return
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    if os.geteuid() != uid or os.getuid() != uid or os.getegid() != gid:
        raise RuntimeError(f"Failed to drop gateway privileges to '{gateway_user}'.")
    os.environ["HOME"] = home
    os.environ["USER"] = uname
    os.environ["LOGNAME"] = uname


def resolve_gateway_mode(
    cli_mode: str | None, *, config_mode: str, allow_observe_mode: bool
) -> Literal["enforce", "observe"]:
    """
    Decide the gateway mode. Observe takes two separate opt-ins, as in the Airlock: the config must permit it
    (`allow_observe_mode = true`) and the operator must pass `--mode observe`. The config alone never switches
    enforcement off, so `config_mode` only matters for the warning the caller prints.
    """
    del config_mode
    if cli_mode not in (None, "enforce", "observe"):
        raise ValueError(f"Unsupported mode {cli_mode!r}; expected 'enforce' or 'observe'.")
    if cli_mode == "observe":
        if not allow_observe_mode:
            raise ValueError("--mode observe requires [runtime].allow_observe_mode = true in the config.")
        return "observe"
    return "enforce"


def run_stdio_proxy(
    *,
    gateway: MCPGateway,
    client_in: BinaryIO | TextIO,
    client_out: TextIO,
    max_line_bytes: int = MAX_LINE_BYTES,
) -> int:
    """Read bounded UTF-8 newline-delimited JSON-RPC frames from client_in and write replies to client_out."""
    for frame, oversized in iter_bounded_frames(client_in, max_line_bytes=max_line_bytes):
        if oversized or frame is None:
            reply: dict[str, Any] | None = _jsonrpc_error(None, JSONRPC_INVALID_REQUEST, "Message too large.")
        else:
            try:
                message = strict_json_loads(frame)
            except (UnicodeDecodeError, json.JSONDecodeError, StrictJsonError):
                reply = _jsonrpc_error(None, JSONRPC_PARSE_ERROR, "Malformed JSON-RPC message.")
            else:
                try:
                    reply = gateway.handle_message(message)
                except Exception:
                    raw_id = message.get("id") if isinstance(message, dict) else None
                    err_id = raw_id if _valid_request_id(raw_id) else None
                    reply = _jsonrpc_error(err_id, JSONRPC_INTERNAL_ERROR, "Internal gateway error (fail-closed).")
        if reply is not None:
            client_out.write(json.dumps(reply, allow_nan=False) + "\n")
            client_out.flush()
        if gateway._aad_tripped:
            return AAD_EXIT_CODE
    return 0


def _inside(path: Path, root: Path) -> str | None:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None


def check_token_caches_outside_workspace(servers: Sequence[Any], workspace_root: Path) -> None:
    """
    Refuse an OAuth token cache inside the agent's workspace.

    Protected paths only stop the agent writing a file, not reading it, and a cache holds live access and refresh
    tokens: an agent that can read one can call the downstream server directly, around the gateway.
    """
    for spec in servers:
        oauth = getattr(spec, "oauth", None)
        cache = getattr(oauth, "token_cache_path", None) if oauth is not None else None
        if cache is not None and _inside(Path(cache), workspace_root) is not None:
            raise ValueError(
                f"Server '{spec.name}' keeps its OAuth token cache inside the workspace ('{cache}'), where the "
                "agent's tools could read it. Move oauth.token_cache_path outside the workspace."
            )


def _build_gateway_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Mellyn Security — MCP stdio JSON-RPC gateway")
    parser.add_argument("--config", type=Path, required=True, help="Gateway or unified config (.toml)")
    parser.add_argument("--workspace", type=Path, default=Path.cwd(), help="Workspace root directory")
    parser.add_argument(
        "--audit-log",
        type=Path,
        default=None,
        help="Append-only hash-chained JSONL audit file (optional if runtime.audit_log is set in mellyn.toml)",
    )
    parser.add_argument(
        "--checkpoint",
        type=Path,
        default=None,
        help="Optional monotonic audit checkpoint JSON file (defaults to MELLYN_AUDIT_CHECKPOINT_PATH if set).",
    )
    parser.add_argument(
        "--mode",
        choices=("enforce", "observe"),
        default=None,
        help=(
            "Execution mode (default: enforce). Observe needs this flag AND [runtime].allow_observe_mode = true; "
            "it lets approval-required calls and scanner hits through and logs them, but never relaxes a DENY"
        ),
    )
    parser.add_argument("--approval-port", type=int, default=0, help="Local approval server port (0 = any free)")
    parser.add_argument(
        "--approval-host",
        default="127.0.0.1",
        choices=("127.0.0.1", "0.0.0.0"),  # noqa: S104 - 0.0.0.0 only inside the internal-only container
        help="Bind address for approval server (127.0.0.1 default; 0.0.0.0 inside isolated internal container)",
    )
    parser.add_argument(
        "--session-id",
        default=None,
        help="Operator-specified persistent session ID (requires [runtime].state_db; never client-chosen)",
    )
    parser.add_argument(
        "--goal",
        default=None,
        help=(
            "Optional operator-supplied session goal shown to approvers for "
            "UNSEEN IN GOAL checks (never agent-supplied)"
        ),
    )
    parser.add_argument(
        "--gateway-user",
        default=os.environ.get("MELLYN_GATEWAY_USER", "").strip() or None,
        help="POSIX user/UID the gateway drops to after spawning isolated downstream servers",
    )
    parser.add_argument(
        "--downstream-user",
        default=os.environ.get("MELLYN_DOWNSTREAM_USER", "").strip() or None,
        help="Unprivileged POSIX user/UID used for downstream MCP child processes",
    )
    return parser


def _resolve_privilege_accounts(
    gateway_user: str | None, downstream_user: str | None
) -> tuple[int | None, int | None, str | None, str | None]:
    check_privilege_separation(
        running_as_root=sys.platform != "win32" and os.geteuid() == 0,
        is_pid1=os.getpid() == 1,
        gateway_user=gateway_user,
        downstream_user=downstream_user,
    )
    ds_uid: int | None = None
    ds_gid: int | None = None
    ds_name: str | None = None
    ds_home: str | None = None
    if downstream_user is not None:
        if os.name != "posix":
            raise RuntimeError("--downstream-user requires a POSIX platform.")
        ds_uid, ds_gid, ds_name, ds_home = _resolve_posix_account(downstream_user)
        if ds_uid == 0:
            raise RuntimeError("--downstream-user must resolve to a non-root UID (UID != 0).")
    if gateway_user is not None:
        if os.name != "posix":
            raise RuntimeError("--gateway-user requires a POSIX platform.")
        gw_uid, _, _, _ = _resolve_posix_account(gateway_user)
        if gw_uid == 0:
            raise RuntimeError("--gateway-user must resolve to a non-root UID (UID != 0).")
        if ds_uid is not None and ds_uid == gw_uid:
            raise RuntimeError("--downstream-user and --gateway-user must resolve to distinct UIDs.")
    return ds_uid, ds_gid, ds_name, ds_home


def main(argv: list[str] | None = None) -> int:
    args = _build_gateway_parser().parse_args(argv)

    launcher_cwd = Path.cwd()
    try:
        check_no_legacy_env()
        unified = load_mellyn_config(args.config)
        config = unified.gateway
        policy = unified.policy
        check_workspace_root(args.workspace, require_mount=os.environ.get("MELLYN_REQUIRE_WORKSPACE_MOUNT") == "1")
    except (PolicyLoadError, WorkspaceConfigError, LegacyConfigError) as exc:
        print(f"Gateway config, policy or workspace rejected (fail-closed): {exc}", file=sys.stderr)
        print(
            f"Hint: run 'mellyn doctor --config {args.config} --workspace {args.workspace}' "
            "to diagnose config, pins, executables, and env vars.",
            file=sys.stderr,
        )
        return 2

    try:
        effective_mode = resolve_gateway_mode(
            args.mode, config_mode=unified.runtime.mode, allow_observe_mode=unified.runtime.allow_observe_mode
        )
    except ValueError as exc:
        print(f"Observe mode rejected (fail-closed): {exc}", file=sys.stderr)
        return 2
    if unified.runtime.mode == "observe" and effective_mode == "enforce":
        print(
            "Config sets [runtime].mode = 'observe', but observe mode also needs --mode observe; running in enforce.",
            file=sys.stderr,
        )

    raw_audit_path = args.audit_log or unified.runtime.audit_log
    if raw_audit_path is None:
        print("Gateway requires --audit-log (or [runtime].audit_log in mellyn.toml).", file=sys.stderr)
        return 2

    raw_session_id = args.session_id if args.session_id is not None else unified.runtime.session_id
    effective_session_id: str | None = None
    if raw_session_id is not None:
        try:
            effective_session_id = validate_operator_session_id(raw_session_id)
        except ValueError as exc:
            print(f"Gateway session ID rejected (fail-closed): {exc}", file=sys.stderr)
            return 2
        if unified.runtime.state_db is None:
            print(
                "Gateway --session-id (or [runtime].session_id) requires [runtime].state_db (fail-closed).",
                file=sys.stderr,
            )
            return 2

    if policy.allowed_mcp_servers is None:
        print("Gateway mode requires 'allowed_mcp_servers' in the policy (fail-closed).", file=sys.stderr)
        return 2
    try:
        effective_goal = validate_operator_goal(args.goal)
    except ValueError as exc:
        print(f"Gateway --goal rejected (fail-closed): {exc}", file=sys.stderr)
        return 2
    not_allowed = [s.name for s in config.servers if s.name not in policy.allowed_mcp_servers]
    if not_allowed:
        print(f"Servers not in the policy's allowed_mcp_servers: {not_allowed}", file=sys.stderr)
        return 2

    workspace_root = args.workspace.resolve()
    audit_log_path = raw_audit_path.resolve()

    try:
        ds_uid, ds_gid, ds_name, ds_home = _resolve_privilege_accounts(args.gateway_user, args.downstream_user)
    except (KeyError, ValueError, RuntimeError) as exc:
        print(f"Privilege separation configuration rejected (fail-closed): {exc}", file=sys.stderr)
        return 2

    # The agent must never be able to edit the files that control its own enforcement. The Authorizer adds the
    # files its audit logger and state store declare (the ledger, its lock and moved-aside siblings, the database).
    entry_files: tuple[OwnedFile, ...] = ((config.path, ("",)), (config.policy_path, ("",)))
    try:
        check_token_caches_outside_workspace(config.servers, workspace_root)
    except ValueError as exc:
        print(f"Gateway config rejected (fail-closed): {exc}", file=sys.stderr)
        return 2

    credentials: CredentialConfig | None = None
    try:
        credentials = CredentialConfig.from_env(roles=frozenset({Role.APPROVER}))
    except CredentialConfigError as exc:
        print(f"Approvals disabled ({exc}); calls needing approval will be denied.", file=sys.stderr)
        print(
            "Hint: configure MELLYN_API_KEY_PEPPER and MELLYN_APPROVER_KEY_DIGEST "
            "(e.g. via 'mellyn init --unified') to enable approvals.",
            file=sys.stderr,
        )

    approval_server: ApprovalHTTPServer | None = None
    servers: dict[str, Downstream] = {}
    audit_file: IO[str] | LedgerHandle | None = None
    state_store: SqliteStateStore | None = None
    gateway: MCPGateway | None = None

    def notify_client(message: dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(message, allow_nan=False) + "\n")
        sys.stdout.flush()

    def on_notification(server: str, message: dict[str, Any]) -> None:
        if gateway is not None:
            gateway.on_downstream_notification(server, message)

    try:
        for spec in config.servers:
            if spec.transport == "stdio":
                servers[spec.name] = StdioDownstream(
                    spec.name,
                    spec.command,
                    cwd=workspace_root,
                    launcher_cwd=launcher_cwd,
                    user=ds_uid,
                    group=ds_gid,
                    child_home=ds_home,
                    child_username=ds_name,
                    on_notification=on_notification,
                    secret_env_names=unified.secret_env_names,
                    pass_env=spec.pass_env,
                )
        if args.gateway_user is not None:
            _drop_gateway_privileges(args.gateway_user)
        for spec in config.servers:
            if spec.transport == "streamable-http":
                if spec.url is None:
                    raise RuntimeError(f"Server '{spec.name}' missing URL for streamable-http transport.")
                servers[spec.name] = StreamableHttpDownstream(
                    spec.name,
                    spec.url,
                    oauth_config=spec.oauth,
                    allowed_domains=policy.allowed_egress_domains | unified.gateway_egress_domains,
                    on_notification=on_notification,
                )

        raw_cp = args.checkpoint
        if raw_cp is None:
            cp_env = os.environ.get(AUDIT_CHECKPOINT_PATH_ENV, "").strip()
            raw_cp = Path(cp_env) if cp_env else None
        signer = load_hmac_signer_from_env()
        checkpoint_store = FileCheckpointStore(raw_cp.resolve()) if raw_cp is not None else None
        seal_env = os.environ.get(AUDIT_SEAL_ON_CLOSE_ENV, "").strip()
        if seal_env not in ("", "0", "1"):
            raise ValueError(f"{AUDIT_SEAL_ON_CLOSE_ENV} must be '0' or '1', got {seal_env!r}.")
        seal_on_close = (seal_env == "1") or (seal_env == "" and signer is not None)
        audit_logger, audit_file = AuditLogger.open_chained(
            audit_log_path,
            canary_tokens=unified.scanner.canary_tokens,
            enforcement_mode=effective_mode,
            source="gateway",
            signer=signer,
            checkpoint_store=checkpoint_store,
            seal_on_close=seal_on_close,
            record_recovery=seal_on_close,
            key_migration=load_ledger_key_migration_from_env(),
        )
        if audit_logger.rotated_legacy_path is not None:
            kind_label = {
                "pre_chain": "unchained pre-1.1",
                "v2_unsigned": "unsigned",
                "v2_prior_signer": "prior-signer",
            }.get(audit_logger.rotated_legacy_format or "", "v1")
            print(
                f"Moved the {kind_label} audit log to {audit_logger.rotated_legacy_path} "
                "and started a new hash-chained log.",
                file=sys.stderr,
            )
        if unified.runtime.state_db is not None:
            state_store = SqliteStateStore(unified.runtime.state_db)

        # One session for the life of the process: no idle expiry, or a client left open overnight would be
        # locked out (the expired session fails closed and the gateway cannot mint a clean one without
        # laundering taint).
        authorizer = Authorizer(
            workspace_root=workspace_root,
            policy_config=policy,
            audit_logger=audit_logger,
            session_ttl_seconds=None,
            state_store=state_store,
            owned_files=entry_files,
        )
        approvals: PendingApprovals | None = None
        if credentials is not None:
            approvals = PendingApprovals(authorizer, user_goal=effective_goal)
            approval_server = ApprovalHTTPServer(
                approvals, credentials, port=args.approval_port, host=args.approval_host
            )
            approval_server.start_in_background()
            print(f"Approvals: python -m mellyn.approve --url {approval_server.url} list", file=sys.stderr)
            print(
                f"Interactive watch: mellyn approve --url {approval_server.url} watch "
                f"(or UI: mellyn ui --approval-url {approval_server.url} --approver-key-file <path>; keep the "
                "approver key out of the shell environment that launches the agent)",
                file=sys.stderr,
            )

        if effective_mode == "observe":
            print(
                "WARNING: mellyn-gateway running in --mode observe "
                "(policy/scanner violations are forwarded and logged, not blocked).",
                file=sys.stderr,
            )

        for srv in servers.values():
            expected_instr_pin = policy.pinned_instructions_hashes.get(srv.name)
            try:
                initialize_downstream(srv, expected_instructions_sha256=expected_instr_pin)
            except RuntimeError as exc:
                if expected_instr_pin is not None:
                    authorizer.audit.record_containment(
                        session_id=effective_session_id or "startup",
                        tool_name="initialize",
                        mcp_server=srv.name,
                        decision="blocked_instructions",
                        reasons=(str(exc),),
                        payload={"instructions_sha256": expected_instr_pin},
                        enforcement_mode=effective_mode,
                        policy_id="gateway.instructions_pin",
                    )
                raise
        effective_max_payload_bytes = (
            unified.runtime.max_payload_bytes if unified.runtime.max_payload_bytes is not None else MAX_ARGUMENTS_BYTES
        )
        gateway = MCPGateway(
            authorizer=authorizer,
            servers=servers,
            approvals=approvals,
            notify_client=notify_client,
            session_id=effective_session_id,
            scanner_config=unified.scanner,
            mode=effective_mode,
            allow_observe_mode=unified.runtime.allow_observe_mode,
            max_payload_bytes=effective_max_payload_bytes,
        )
        return run_stdio_proxy(
            gateway=gateway,
            client_in=sys.stdin,
            client_out=sys.stdout,
            max_line_bytes=max(MAX_LINE_BYTES, effective_max_payload_bytes + 4096),
        )
    except (OSError, RuntimeError, ValueError, AuditChainError, StateStoreError, OAuthError) as exc:
        print(f"Gateway stopped (fail-closed): {exc}", file=sys.stderr)
        return 2
    finally:
        for server in servers.values():
            server.close()
        if approval_server is not None:
            approval_server.shutdown()
            approval_server.server_close()
        if state_store is not None:
            state_store.close()
        if audit_file is not None and not audit_file.closed:
            audit_file.close()


if __name__ == "__main__":
    raise SystemExit(main())
