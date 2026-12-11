"""Unified `mellyn` CLI dispatching turn-key workspace setup, gateway runtime, and Airlock tools."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from mellyn.audit import verify_gateway_audit_file
from mellyn.core.audit_signing import (
    load_hmac_verifier_from_options,
    read_checkpoint_file,
)
from mellyn.core.audit_storage import LedgerIntegrityError, is_link_or_junction
from mellyn.credentials import CredentialConfigError
from mellyn.init_cmd import InitError, init_workspace, run_up
from mellyn.legacy_env import LegacyConfigError
from mellyn.policy import SMB_SERVER_PRESETS
from mellyn.policy_loader import PolicyLoadError

MELLYN_VERSION = "1.0.0"

_AIRLOCK_VERIFY_MODULE = "mellyn.ir_lab.reconstruct"
_AIRLOCK_VERIFY_HINT = (
    "The `verify` command on Airlock ledgers requires pydantic "
    "(install with `pip install pydantic>=2.10.0` or `pip install mellyn-security`)."
)
_AIRLOCK_PIN_MODULE = "mellyn.airlock.pin_cli"
_PYDANTIC_INSTALL_HINT = "install with `pip install pydantic>=2.10.0` or `pip install mellyn-security`"
_AIRLOCK_PIN_HINT = f"The `pin` command requires pydantic ({_PYDANTIC_INSTALL_HINT})."
_GATEWAY_PIN_FLAGS = frozenset(
    {"--name", "--config", "--preset", "--trusted", "--untrusted", "--cwd", "--json", "--url"}
)
_GATEWAY_PIN_PREFIXES = ("--name=", "--config=", "--preset=", "--cwd=", "--url=")

_PASSTHROUGH_MODULES: dict[str, tuple[str, str | None]] = {
    "import": ("mellyn.import_cmd", None),
    "doctor": ("mellyn.doctor", None),
    "proxy": ("mellyn.mcp_gateway", None),
    "approve": ("mellyn.approve", None),
    "sync-egress": ("mellyn.egress_proxy", None),
    "airlock": ("mellyn.airlock.proxy", f"The `airlock` command requires pydantic ({_PYDANTIC_INSTALL_HINT})."),
    "bench": ("mellyn.egress.bench", f"The `bench` command requires pydantic ({_PYDANTIC_INSTALL_HINT})."),
    "ui": ("mellyn.ui.server", None),
}

_HELP_TEXT = """\
usage: mellyn <command> [args...]

Mellyn Security — Turn-Key MCP Security & Airlock CLI

Setup & Control Plane:
  import       Convert Claude Desktop / Cursor / VS Code MCP JSON into a pinned unified mellyn.toml
  doctor       Validate config, workspace, executables, pins, env vars, audit ledger, and approvals
  init         Generate starter .env (digests only) & split configs (deprecated) or unified mellyn.toml (--unified)
  presets      List curated SMB MCP server presets (filesystem, fetch, github, linear, slack, postgres)
  up           Validate .env + the containers' policy, sync squid.conf from it, and run docker compose up
  proxy        Run the multi-server MCP stdio security gateway
  approve      Watch, list, approve, stats, batch-review, or reject held gateway calls (Role.APPROVER)
  sync-egress  Regenerate deploy/egress/squid.conf from a policy TOML/JSON file
  version      Print the Mellyn Security version

Containment & Forensics (Gateway & Airlock):
  airlock      Run the fail-closed stdio Airlock proxy with AAD kill switch
  pin          Inspect & pin a server into mellyn.toml (--name, --config) or standalone Airlock policy (--output)
  verify       Verify Gateway or Airlock audit.jsonl hash chain (auto-detected)
  ui           Launch the loopback-only Audit & Incident Explorer web UI (127.0.0.1 only)
  bench        Run the obfuscated canary & secret scanner benchmark
"""


def _run_main(fn: Callable[[list[str]], int | None], rest: list[str]) -> int:
    try:
        result = fn(rest)
    except SystemExit as exc:
        if isinstance(exc.code, int):
            return exc.code
        return 0 if exc.code is None else 1
    return 0 if result is None else int(result)


def _parse_args_or_exit(parser: argparse.ArgumentParser, argv: list[str]) -> tuple[argparse.Namespace | None, int]:
    try:
        return parser.parse_args(argv), 0
    except SystemExit as exc:
        return None, exc.code if isinstance(exc.code, int) else 0


def _dispatch_module(module_name: str, rest: list[str], *, optional_hint: str | None = None) -> int:
    try:
        mod = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        if optional_hint is not None:
            print(f"{optional_hint} ({exc})", file=sys.stderr)
            return 2
        raise
    fn = mod.main
    return _run_main(fn, rest)


def _cmd_init(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="mellyn init",
        description="Scaffold .env (digests only), mellyn-policy.toml, mellyn-gateway.toml, and optional squid.conf.",
    )
    parser.add_argument("--dir", type=Path, default=Path("."), help="Target directory (default: current directory)")
    parser.add_argument(
        "--preset",
        action="append",
        dest="presets",
        help="Curated server preset to include (repeatable; default: mcp-filesystem)",
    )
    parser.add_argument(
        "--domain",
        action="append",
        dest="domains",
        default=[],
        help="Additional outbound HTTPS domain to allowlist (repeatable)",
    )
    parser.add_argument("--workspace", type=Path, default=None, help="Workspace path to record as MELLYN_WORKSPACE")
    parser.add_argument(
        "--team",
        action="store_true",
        help="Generate production .env settings and write squid.conf alongside configs",
    )
    parser.add_argument("--squid-output", type=Path, default=None, help="Explicit output path for squid.conf")
    parser.add_argument(
        "--unified",
        action="store_true",
        help="Write a single schema_version = 2 mellyn.toml instead of split policy/gateway TOMLs",
    )
    parser.add_argument(
        "--canary",
        action="append",
        dest="canaries",
        default=[],
        help="Canary token to register under [scanner].canary_tokens (requires --unified; repeatable)",
    )
    parser.add_argument("--force", action="store_true", help="Overwrite existing generated files")
    parser.add_argument(
        "--quiet-keys",
        action="store_true",
        help="Do not print the newly generated raw role API keys to stdout",
    )
    args, exit_code = _parse_args_or_exit(parser, argv)
    if args is None:
        return exit_code

    if args.canaries and not args.unified:
        print("mellyn init failed: --canary requires --unified.", file=sys.stderr)
        return 2

    presets = tuple(args.presets) if args.presets else ("mcp-filesystem",)
    try:
        res = init_workspace(
            args.dir,
            presets=presets,
            team=args.team,
            workspace_root=args.workspace,
            extra_domains=args.domains,
            force=args.force,
            squid_output=args.squid_output,
            unified=args.unified,
            canary_tokens=args.canaries,
        )
    except (InitError, PolicyLoadError, CredentialConfigError, ValueError, OSError) as exc:
        print(f"mellyn init failed: {exc}", file=sys.stderr)
        return 2

    print(f"Initialized Mellyn workspace in {res.env_path.parent} (presets: {', '.join(res.presets)}):")
    print(f"  env:     {res.env_path} (pepper + digests only; no raw role keys stored)")
    if res.mellyn_config_path is not None:
        print(f"  config:  {res.mellyn_config_path} (unified schema_version=2 config)")
        cfg_for_next: Path | None = res.mellyn_config_path
    else:
        print(f"  policy:  {res.policy_path} (folder mounted read-only into the containers; .env stays outside it)")
        print(f"  gateway: {res.gateway_path}")
        print(
            "  Note:    Split v1 configs are deprecated; use `mellyn import <client.json>` or "
            "`mellyn init --unified` for unified mellyn.toml (schema_version = 2)."
        )
        cfg_for_next = res.gateway_path
    if res.squid_path is not None:
        print(f"  squid:   {res.squid_path}")

    if not args.quiet_keys:
        print("\nOne-time API keys (store safely; only their HMAC-SHA256 digests were saved in .env):")
        print(f"  MELLYN_AGENT_KEY    = {res.credentials.agent_key}")
        print(f"  MELLYN_APPROVER_KEY = {res.credentials.approver_key}")

    print("\nNext steps (replace the placeholder server commands in the config first):")
    print(f"  Local:      mellyn proxy --config {cfg_for_next} --workspace . --audit-log mellyn-audit.jsonl")
    print(f"  Containers: mellyn up --env-file {res.env_path}   (uses the generated config)")
    return 0


def _cmd_presets(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="mellyn presets", description="List curated SMB MCP server presets.")
    args, exit_code = _parse_args_or_exit(parser, argv)
    if args is None:
        return exit_code

    print("Curated SMB MCP Server Presets:")
    for name in sorted(SMB_SERVER_PRESETS):
        prof = SMB_SERVER_PRESETS[name]
        domains = ", ".join(prof.egress_domains) if prof.egress_domains else "(none)"
        trust = "trusted" if prof.trusted else "untrusted (auto-taints session)"
        tool_count = len(prof.default_tool_risk_tiers)
        print(f"  - {prof.preset_name:<15} [{trust}] tools={tool_count:<2} domains={domains}")
        print(f"    {prof.description}")
    return 0


def _cmd_up(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="mellyn up",
        description="Validate .env + policy, regenerate squid.conf, and launch Docker Compose.",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        help=(
            "Optional check: refuse to start unless this is the policy the containers will load. By default the "
            "policy comes from MELLYN_CONFIG_DIR/MELLYN_POLICY_FILE in --env-file (set by `mellyn init`), "
            "falling back to config/mellyn-policy.example.toml"
        ),
    )
    parser.add_argument(
        "--compose",
        type=Path,
        default=Path("deploy/docker-compose.yml"),
        help="Docker Compose file (default: deploy/docker-compose.yml)",
    )
    parser.add_argument(
        "--squid-output",
        type=Path,
        default=Path("deploy/egress/squid.conf"),
        help="Target squid.conf path (default: deploy/egress/squid.conf)",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=Path(".env"),
        help="Environment file containing pepper & digests (default: .env)",
    )
    parser.add_argument("--no-env-check", action="store_true", help="Skip reading/validating --env-file")
    parser.add_argument(
        "--profile",
        action="append",
        dest="profiles",
        default=[],
        help="Compose profile to enable (repeatable, e.g. --profile relay)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate everything and print the docker compose command, without writing squid.conf or starting it",
    )
    args, exit_code = _parse_args_or_exit(parser, argv)
    if args is None:
        return exit_code

    try:
        rc, cmd = run_up(
            policy_path=args.policy,
            compose_file=args.compose,
            squid_output=args.squid_output,
            env_file=None if args.no_env_check else args.env_file,
            profiles=args.profiles,
            dry_run=args.dry_run,
        )
    except (InitError, PolicyLoadError, CredentialConfigError, LegacyConfigError, ValueError, OSError) as exc:
        print(f"mellyn up pre-flight failed (fail-closed): {exc}", file=sys.stderr)
        return 2

    if args.dry_run:
        print(f"Dry run: checks passed; nothing was written. A real run regenerates {args.squid_output} and runs:")
        print("  " + " ".join(cmd))
    return int(rc)


def _extract_verify_ledger_path(rest: Sequence[str]) -> Path | None:
    """Return the positional ledger path when inspecting without unsupported flags."""
    skip_next = False
    for tok in rest:
        if skip_next:
            skip_next = False
            continue
        if tok in ("-h", "--help", "--json", "--allow-prefix", "--require-signed"):
            continue
        if tok in ("--anchor-seq", "--anchor-hash", "--checkpoint", "--hmac-key-file", "--hmac-key-env"):
            skip_next = True
            continue
        if tok.startswith(("--anchor-seq=", "--anchor-hash=", "--checkpoint=", "--hmac-key-file=", "--hmac-key-env=")):
            continue
        if tok.startswith("-"):
            return None
        return Path(tok)
    return None


def _looks_like_gateway_ledger(path: Path) -> bool:
    """Return True when the first non-empty JSON line is a Gateway/Authorizer v1 or v2 record."""
    try:
        if is_link_or_junction(path) or is_link_or_junction(path.parent) or not path.is_file():
            return False
        with path.open("r", encoding="utf-8") as handle:
            for raw in handle:
                stripped = raw.strip()
                if not stripped:
                    continue
                obj = json.loads(stripped)
                if not isinstance(obj, dict):
                    return False
                if obj.get("schema_version") == 2 and obj.get("source") in ("gateway", "authorizer"):
                    return True
                return "audit_id" in obj and "event" not in obj
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    return False


def _verify_gateway_ledger_cli(argv: list[str]) -> int:
    from mellyn.audit import AuditChainError, ChainVerificationResult

    parser = argparse.ArgumentParser(
        prog="mellyn verify",
        description="Verify the cryptographic hash chain of a Mellyn Gateway JSONL audit log.",
    )
    parser.add_argument("ledger", type=Path, help="Path to gateway audit JSONL file")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON verification report")
    parser.add_argument("--anchor-seq", type=int, default=None, help="Optional external anchor seq number.")
    parser.add_argument("--anchor-hash", default=None, help="Optional external anchor SHA-256 hex digest.")
    parser.add_argument("--checkpoint", type=Path, default=None, help="Optional monotonic checkpoint JSON file.")
    parser.add_argument("--hmac-key-file", type=Path, default=None, help="Path to HMAC-SHA256 verification key file.")
    parser.add_argument(
        "--hmac-key-env",
        default=None,
        help="Environment variable name holding the HMAC-SHA256 verification key.",
    )
    parser.add_argument(
        "--require-signed",
        action="store_true",
        help="Fail closed unless every ledger entry is cryptographically signed and verified.",
    )
    parser.add_argument(
        "--allow-prefix",
        action="store_true",
        help="Exit 0 instead of 3 when the prefix chain is valid but tail completeness is unproven.",
    )
    args, exit_code = _parse_args_or_exit(parser, argv)
    if args is None:
        return exit_code

    anchor: tuple[int, str] | None = None
    if args.anchor_seq is not None or args.anchor_hash is not None:
        if args.anchor_seq is None or args.anchor_hash is None:
            print("mellyn verify: --anchor-seq and --anchor-hash must be supplied together.", file=sys.stderr)
            return 2
        anchor = (args.anchor_seq, args.anchor_hash)

    try:
        verifier = load_hmac_verifier_from_options(
            key_file=args.hmac_key_file,
            key_env=args.hmac_key_env,
        )
        checkpoint = read_checkpoint_file(args.checkpoint) if args.checkpoint is not None else None
    except (ValueError, LedgerIntegrityError, OSError) as exc:
        print(f"mellyn verify: {exc}", file=sys.stderr)
        return 2

    try:
        result = verify_gateway_audit_file(
            args.ledger,
            anchor=anchor,
            verifier=verifier,
            checkpoint=checkpoint,
            require_signed=bool(args.require_signed),
        )
    except AuditChainError as exc:
        result = ChainVerificationResult(
            valid=False,
            entry_count=0,
            last_seq=None,
            last_hash="0" * 64,
            first_invalid_line=1,
            reason=str(exc),
        )

    if args.json:
        payload = {
            "ledger_type": "gateway",
            "valid": result.valid,
            "entry_count": result.entry_count,
            "last_seq": result.last_seq,
            "last_hash": result.last_hash,
            "first_invalid_line": result.first_invalid_line,
            "reason": result.reason,
            "anchored": anchor is not None,
            "checkpointed": checkpoint is not None,
            "end_proven": result.end_proven,
            "end_proof": result.end_proof,
            "signed": result.signed,
            "signature_verified": result.signature_verified,
            "sealed": result.sealed,
            "key_id": result.key_id,
            "ledger_format": result.ledger_format,
            "segment_count": result.segment_count,
        }
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    elif not result.valid:
        print(
            f"Gateway audit chain INVALID (line {result.first_invalid_line}): {result.reason}",
            file=sys.stderr,
        )
    elif result.end_proven:
        seg_suffix = f" across {result.segment_count} segments" if result.segment_count > 1 else ""
        print(
            f"Gateway audit chain VALID (end proven via {result.end_proof}, "
            f"{result.entry_count} entries{seg_suffix}, last_seq={result.last_seq}, last_hash={result.last_hash})"
        )
    else:
        seg_suffix = f" across {result.segment_count} segments" if result.segment_count > 1 else ""
        # A signed seal shows the last writing session closed cleanly, not that no later entries were cut off.
        sealed_note = "; last session sealed, which does not prove the tail" if result.sealed else ""
        print(
            f"Gateway audit chain VALID PREFIX, END UNPROVEN ({result.entry_count} entries{seg_suffix}, "
            f"last_seq={result.last_seq}, last_hash={result.last_hash}{sealed_note}) — supply --checkpoint "
            "or --anchor-seq/--anchor-hash (pass --allow-prefix to accept an unanchored prefix)"
        )
    if not result.valid:
        return 2
    if not result.end_proven and not args.allow_prefix:
        return 3
    return 0


def _cmd_verify(rest: list[str]) -> int:
    ledger = _extract_verify_ledger_path(rest)
    if ledger is not None and _looks_like_gateway_ledger(ledger):
        return _verify_gateway_ledger_cli(rest)
    return _dispatch_module(_AIRLOCK_VERIFY_MODULE, rest, optional_hint=_AIRLOCK_VERIFY_HINT)


def _uses_gateway_pin(rest: Sequence[str]) -> bool:
    """Return True when flags before `--` target unified `mellyn.toml` pinning rather than standalone Airlock."""
    for tok in rest:
        if tok == "--":
            return False
        if tok in _GATEWAY_PIN_FLAGS or tok.startswith(_GATEWAY_PIN_PREFIXES):
            return True
    return False


def _cmd_pin(rest: list[str]) -> int:
    if _uses_gateway_pin(rest):
        return _dispatch_module("mellyn.pin_gateway", rest)
    return _dispatch_module(_AIRLOCK_PIN_MODULE, rest, optional_hint=_AIRLOCK_PIN_HINT)


_BUILTIN_COMMANDS: dict[str, Callable[[list[str]], int]] = {
    "init": _cmd_init,
    "presets": _cmd_presets,
    "up": _cmd_up,
    "pin": _cmd_pin,
    "verify": _cmd_verify,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for the unified `mellyn` CLI."""
    raw = sys.argv[1:] if argv is None else list(argv)
    if not raw or raw[0] in ("-h", "--help", "help"):
        sys.stdout.write(_HELP_TEXT)
        return 0

    cmd, rest = raw[0], raw[1:]
    if cmd == "version" or cmd == "--version":
        print(f"mellyn-security {MELLYN_VERSION}")
        return 0
    if cmd in _BUILTIN_COMMANDS:
        return _BUILTIN_COMMANDS[cmd](rest)
    if cmd in _PASSTHROUGH_MODULES:
        mod_name, hint = _PASSTHROUGH_MODULES[cmd]
        return _dispatch_module(mod_name, rest, optional_hint=hint)

    print(f"Unknown mellyn subcommand '{cmd}'. Run `mellyn --help` for usage.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
