"""
Zero-mutation preflight diagnostics (`mellyn doctor`) for Mellyn Security configurations.

Validates:
- Unified `mellyn.toml` (`schema_version = 2`) or legacy v1 paired configuration loading.
- `[runtime].mode` posture (`enforce` vs `observe`) and workspace root integrity (non-symlink dir).
- Downstream stdio executable availability (`PATH` / explicit path) and HTTP URL validation.
- AgBOM tool pin coverage and floating package warnings (`npx`, `uvx`, `pipx`, `docker run`).
- Presence of required `pass_env` and OAuth `*_env` variables (checking membership ONLY — never reading
  or printing secret values).
- Durable audit ledger hash-chain verification or parent-directory writability.
- Optional loopback TCP reachability check against `--approval-url` (zero credentials sent).

Stdlib + `mellyn.*` only (zero Pydantic, zero subprocess spawning, zero mutation).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, TextIO
from urllib.parse import urlparse

from mellyn.approve import validate_approval_url
from mellyn.audit import AuditChainError, verify_gateway_audit_file
from mellyn.core.audit_signing import (
    LedgerCheckpoint,
    LedgerVerifier,
    load_hmac_verifier_from_options,
    read_checkpoint_file,
)
from mellyn.core.audit_storage import LedgerIntegrityError, is_link_or_junction
from mellyn.onboarding import detect_floating_package_warnings
from mellyn.policy_loader import PolicyLoadError
from mellyn.safe_http import validate_outbound_url
from mellyn.unified_config import UnifiedConfig, load_mellyn_config

_DEFAULT_CONFIG_CANDIDATES: tuple[Path, ...] = (
    Path("mellyn.toml"),
    Path("config/mellyn-gateway.toml"),
    Path("mellyn-gateway.toml"),
)


@dataclass(frozen=True)
class DoctorCheck:
    """Single preflight diagnostic check emitted by `mellyn doctor`."""

    id: str
    status: Literal["ok", "warn", "fail"]
    summary: str
    detail: str = ""
    hint: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "status": self.status,
            "summary": self.summary,
            "detail": self.detail,
            "hint": self.hint,
        }


@dataclass(frozen=True)
class DoctorReport:
    """Aggregated `mellyn doctor` preflight result."""

    config_path: Path | None
    checks: tuple[DoctorCheck, ...]
    ok_count: int
    warn_count: int
    fail_count: int
    healthy: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "config_path": str(self.config_path) if self.config_path is not None else None,
            "ok": self.healthy,
            "counts": {
                "ok": self.ok_count,
                "warn": self.warn_count,
                "fail": self.fail_count,
            },
            "checks": [chk.to_dict() for chk in self.checks],
        }


def _discover_config_path(config_path: Path | None) -> Path | None:
    if config_path is not None:
        return config_path
    for candidate in _DEFAULT_CONFIG_CANDIDATES:
        if candidate.exists():
            return candidate
    return None


def _check_executable(exe: str) -> tuple[bool, str]:
    if "/" in exe or "\\" in exe or Path(exe).is_absolute():
        target = Path(exe)
        if target.is_file():
            return True, str(target.resolve())
        return False, f"Executable file does not exist: '{exe}'."
    resolved = shutil.which(exe)
    if resolved is not None:
        return True, resolved
    return False, f"Executable '{exe}' was not found on PATH."


def _check_audit_ledger(
    ledger_path: Path | None,
    *,
    verifier: LedgerVerifier | None,
    checkpoint: LedgerCheckpoint | None,
) -> DoctorCheck:
    if ledger_path is None:
        return DoctorCheck(
            id="audit.ledger",
            status="warn",
            summary="No durable audit log path configured.",
            hint="Pass --audit-log PATH or set [runtime].audit_log in mellyn.toml.",
        )
    if is_link_or_junction(ledger_path) or is_link_or_junction(ledger_path.parent):
        return DoctorCheck(
            id="audit.ledger",
            status="fail",
            summary=f"Refusing symlink or junction audit ledger path '{ledger_path}'.",
            hint="Use a regular non-symlink directory and file for audit logs.",
        )
    if ledger_path.exists():
        if not ledger_path.is_file():
            return DoctorCheck(
                id="audit.ledger",
                status="fail",
                summary=f"Audit log path '{ledger_path}' is not a regular file.",
            )
        try:
            ver = verify_gateway_audit_file(
                ledger_path,
                verifier=verifier,
                checkpoint=checkpoint,
            )
        except AuditChainError as exc:
            return DoctorCheck(
                id="audit.ledger",
                status="fail",
                summary="Audit ledger verification raised an integrity error.",
                detail=str(exc),
                hint="Inspect the ledger with `mellyn verify` before resuming operations.",
            )
        if not ver.valid:
            return DoctorCheck(
                id="audit.ledger",
                status="fail",
                summary=f"Audit ledger hash chain INVALID (line {ver.first_invalid_line}).",
                detail=ver.reason or "",
                hint="Do not append to a tampered ledger; inspect with `mellyn verify` / `mellyn ui`.",
            )
        if ver.end_proven:
            return DoctorCheck(
                id="audit.ledger",
                status="ok",
                summary=f"Audit ledger hash chain valid and end-proven ({ver.entry_count} entries).",
                detail=f"end_proof={ver.end_proof}",
            )
        return DoctorCheck(
            id="audit.ledger",
            status="warn",
            summary=f"Audit ledger prefix valid ({ver.entry_count} entries), end unproven.",
            detail=ver.reason or "",
            hint="Pass --checkpoint to prove tail completeness against truncation.",
        )

    parent = ledger_path.parent
    if not parent.exists() or not parent.is_dir():
        return DoctorCheck(
            id="audit.ledger",
            status="fail",
            summary=f"Audit log parent directory '{parent}' does not exist.",
            hint=f"Create '{parent}' or choose an existing directory.",
        )
    if not os.access(parent, os.W_OK):
        return DoctorCheck(
            id="audit.ledger",
            status="fail",
            summary=f"Audit log directory '{parent}' is not writable.",
            hint="Ensure the operator user has write permissions to the audit log directory.",
        )
    return DoctorCheck(
        id="audit.ledger",
        status="ok",
        summary=f"Audit log path '{ledger_path}' directory is ready and writable.",
    )


def _check_approval_url(approval_url: str) -> DoctorCheck:
    try:
        clean_url = validate_approval_url(approval_url)
    except ValueError as exc:
        return DoctorCheck(
            id="approvals.server",
            status="fail",
            summary="Approval server URL rejected.",
            detail=str(exc),
            hint="Use a loopback URL such as http://127.0.0.1:<port>.",
        )
    parsed = urlparse(clean_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    try:
        with socket.create_connection((host, port), timeout=1.0):
            return DoctorCheck(
                id="approvals.server",
                status="ok",
                summary=f"Approval server is reachable at {clean_url}.",
            )
    except OSError as exc:
        return DoctorCheck(
            id="approvals.server",
            status="fail",
            summary=f"Approval server is unreachable at {clean_url}.",
            detail=str(exc),
            hint="Verify `mellyn proxy` is running and inspect stderr for the active approval URL.",
        )


def run_doctor(
    *,
    config_path: Path | None = None,
    workspace_root: Path = Path("."),
    audit_log: Path | None = None,
    checkpoint_path: Path | None = None,
    hmac_key_file: Path | None = None,
    hmac_key_env: str | None = None,
    approval_url: str | None = None,
    env: Mapping[str, str] | None = None,
) -> DoctorReport:
    """Execute read-only Mellyn deployment preflight checks and return a structured `DoctorReport`."""
    checks: list[DoctorCheck] = []
    env_map: Mapping[str, str] = os.environ if env is None else env

    verifier: LedgerVerifier | None = None
    checkpoint: LedgerCheckpoint | None = None
    verifier_error: str | None = None
    try:
        verifier = load_hmac_verifier_from_options(
            key_file=hmac_key_file,
            key_env=hmac_key_env,
            environ=env_map,
        )
        if checkpoint_path is not None:
            checkpoint = read_checkpoint_file(checkpoint_path)
    except (ValueError, LedgerIntegrityError, OSError) as exc:
        verifier_error = str(exc)

    if is_link_or_junction(workspace_root):
        checks.append(
            DoctorCheck(
                id="workspace.root",
                status="fail",
                summary=f"Refusing symlink or junction workspace root '{workspace_root}'.",
                hint="Pass a real directory to --workspace.",
            )
        )
    elif not workspace_root.exists() or not workspace_root.is_dir():
        checks.append(
            DoctorCheck(
                id="workspace.root",
                status="fail",
                summary=f"Workspace root '{workspace_root}' does not exist or is not a directory.",
                hint="Pass an existing workspace directory to --workspace.",
            )
        )
    else:
        checks.append(
            DoctorCheck(
                id="workspace.root",
                status="ok",
                summary=f"Workspace root is valid ({workspace_root.resolve()}).",
            )
        )

    discovered = _discover_config_path(config_path)
    unified: UnifiedConfig | None = None
    if discovered is None:
        checks.append(
            DoctorCheck(
                id="config.load",
                status="fail",
                summary="No Mellyn configuration found.",
                detail="Checked mellyn.toml, config/mellyn-gateway.toml, and mellyn-gateway.toml.",
                hint="Run `mellyn import <client-config.json>` or `mellyn init --unified` to create mellyn.toml.",
            )
        )
    elif is_link_or_junction(discovered) or is_link_or_junction(discovered.parent):
        checks.append(
            DoctorCheck(
                id="config.load",
                status="fail",
                summary=f"Refusing symlink or junction config path '{discovered}'.",
                hint="Use a regular non-symlink mellyn.toml file.",
            )
        )
    else:
        try:
            unified = load_mellyn_config(discovered)
        except (PolicyLoadError, OSError, ValueError) as exc:
            checks.append(
                DoctorCheck(
                    id="config.load",
                    status="fail",
                    summary=f"Failed to load configuration '{discovered}'.",
                    detail=str(exc),
                    hint="Fix the reported config error or regenerate via `mellyn import` / `mellyn pin`.",
                )
            )
        else:
            if unified.schema_version == 1:
                checks.append(
                    DoctorCheck(
                        id="config.load",
                        status="warn",
                        summary=f"Legacy split v1 configuration loaded ({discovered.name}).",
                        detail=f"{len(unified.gateway.servers)} server(s) configured.",
                        hint=(
                            "Migrate to unified mellyn.toml via `mellyn import <client.json>` or "
                            "`mellyn init --unified`."
                        ),
                    )
                )
            else:
                checks.append(
                    DoctorCheck(
                        id="config.load",
                        status="ok",
                        summary=f"Unified mellyn.toml loaded ({len(unified.gateway.servers)} server(s)).",
                        detail=str(unified.path),
                    )
                )

    if unified is not None:
        if unified.runtime.mode == "observe":
            checks.append(
                DoctorCheck(
                    id="runtime.mode",
                    status="warn",
                    summary="Runtime mode is 'observe' (violations logged without blocking).",
                    hint="Set mode = 'enforce' under [runtime] for active containment.",
                )
            )
        else:
            checks.append(
                DoctorCheck(
                    id="runtime.mode",
                    status="ok",
                    summary="Runtime mode is 'enforce'.",
                )
            )

        for spec in unified.gateway.servers:
            if spec.transport == "stdio":
                if not spec.command:
                    checks.append(
                        DoctorCheck(
                            id=f"server.{spec.name}.executable",
                            status="fail",
                            summary=f"Stdio server '{spec.name}' has an empty command.",
                        )
                    )
                else:
                    exe_ok, exe_detail = _check_executable(spec.command[0])
                    checks.append(
                        DoctorCheck(
                            id=f"server.{spec.name}.executable",
                            status="ok" if exe_ok else "fail",
                            summary=(
                                f"Executable found for '{spec.name}' ({spec.command[0]})."
                                if exe_ok
                                else f"Executable missing for '{spec.name}' ({spec.command[0]})."
                            ),
                            detail=exe_detail,
                            hint="" if exe_ok else f"Install '{spec.command[0]}' or update [[servers]].command.",
                        )
                    )
                    pkg_warnings = detect_floating_package_warnings(spec.command, server_name=spec.name)
                    if pkg_warnings:
                        checks.append(
                            DoctorCheck(
                                id=f"server.{spec.name}.floating_package",
                                status="warn",
                                summary=f"Floating package or container tag detected for '{spec.name}'.",
                                detail=" ".join(pkg_warnings),
                                hint="Pin an exact package version or @sha256 container digest.",
                            )
                        )
                    else:
                        checks.append(
                            DoctorCheck(
                                id=f"server.{spec.name}.floating_package",
                                status="ok",
                                summary=f"Command for '{spec.name}' does not use a floating package runner.",
                            )
                        )
            else:
                if not spec.url:
                    checks.append(
                        DoctorCheck(
                            id=f"server.{spec.name}.url",
                            status="fail",
                            summary=f"Streamable HTTP server '{spec.name}' is missing 'url'.",
                        )
                    )
                else:
                    try:
                        clean_url = validate_outbound_url(spec.url, allow_loopback_http=False)
                    except ValueError as exc:
                        checks.append(
                            DoctorCheck(
                                id=f"server.{spec.name}.url",
                                status="fail",
                                summary=f"Remote URL rejected for '{spec.name}'.",
                                detail=str(exc),
                            )
                        )
                    else:
                        checks.append(
                            DoctorCheck(
                                id=f"server.{spec.name}.url",
                                status="ok",
                                summary=f"Remote HTTPS URL valid for '{spec.name}'.",
                                detail=clean_url,
                            )
                        )

            has_blob_pin = spec.name in unified.policy.pinned_tool_hashes
            per_tool = unified.policy.pinned_per_tool_hashes.get(spec.name, {})
            if has_blob_pin or per_tool:
                checks.append(
                    DoctorCheck(
                        id=f"server.{spec.name}.pins",
                        status="ok",
                        summary=f"AgBOM pins configured for '{spec.name}' ({len(per_tool)} per-tool pin(s)).",
                    )
                )
            else:
                cfg_label = str(discovered) if discovered is not None else "mellyn.toml"
                checks.append(
                    DoctorCheck(
                        id=f"server.{spec.name}.pins",
                        status="warn",
                        summary=f"Server '{spec.name}' has no AgBOM tool pins.",
                        hint=f"Run `mellyn pin --name {spec.name} --config {cfg_label}` to pin tools.",
                    )
                )

            req_envs: list[str] = list(spec.pass_env)
            if spec.oauth is not None:
                for env_name in (
                    spec.oauth.bearer_token_env,
                    spec.oauth.client_secret_env,
                    spec.oauth.client_id_env,
                ):
                    if env_name and env_name not in req_envs:
                        req_envs.append(env_name)
            if req_envs:
                missing_envs = [name for name in req_envs if not env_map.get(name)]
                if missing_envs:
                    checks.append(
                        DoctorCheck(
                            id=f"server.{spec.name}.env",
                            status="warn",
                            summary=(
                                f"Server '{spec.name}' references unset environment variable(s): "
                                f"{', '.join(missing_envs)}."
                            ),
                            hint="Export before starting `mellyn proxy`: "
                            + ", ".join(f"export {name}=..." for name in missing_envs),
                        )
                    )
                else:
                    checks.append(
                        DoctorCheck(
                            id=f"server.{spec.name}.env",
                            status="ok",
                            summary=f"All {len(req_envs)} required environment variable(s) set for '{spec.name}'.",
                        )
                    )

    if verifier_error is not None:
        checks.append(
            DoctorCheck(
                id="audit.ledger",
                status="fail",
                summary="Failed to load audit verification options.",
                detail=verifier_error,
                hint="Check --hmac-key-file, --hmac-key-env, or --checkpoint.",
            )
        )
    else:
        effective_ledger = audit_log if audit_log is not None else (unified.runtime.audit_log if unified else None)
        checks.append(_check_audit_ledger(effective_ledger, verifier=verifier, checkpoint=checkpoint))

    if approval_url is not None:
        checks.append(_check_approval_url(approval_url))

    ok_count = sum(1 for c in checks if c.status == "ok")
    warn_count = sum(1 for c in checks if c.status == "warn")
    fail_count = sum(1 for c in checks if c.status == "fail")
    return DoctorReport(
        config_path=discovered,
        checks=tuple(checks),
        ok_count=ok_count,
        warn_count=warn_count,
        fail_count=fail_count,
        healthy=fail_count == 0,
    )


def _print_report(report: DoctorReport, *, out: TextIO) -> None:
    label_map = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL"}
    out.write("Mellyn Doctor Preflight Report\n")
    for chk in report.checks:
        out.write(f"  [{label_map[chk.status]}] {chk.id}: {chk.summary}\n")
        if chk.detail:
            out.write(f"         detail: {chk.detail}\n")
        if chk.hint:
            out.write(f"         hint:   {chk.hint}\n")
    out.write(f"Summary: {report.ok_count} ok, {report.warn_count} warn, {report.fail_count} fail\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mellyn doctor",
        description="Run read-only preflight checks on Mellyn config, pins, executables, env vars, and audit logs.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to mellyn.toml or legacy gateway config (auto-discovers ./mellyn.toml by default).",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path("."),
        help="Workspace directory to validate (default: current directory).",
    )
    parser.add_argument(
        "--audit-log",
        type=Path,
        default=None,
        help="Audit JSONL path to verify (overrides [runtime].audit_log if supplied).",
    )
    parser.add_argument("--checkpoint", type=Path, default=None, help="Optional checkpoint JSON for end proof.")
    parser.add_argument("--hmac-key-file", type=Path, default=None, help="Optional HMAC-SHA256 verification key file.")
    parser.add_argument("--hmac-key-env", default=None, help="Optional HMAC-SHA256 verification key env var name.")
    parser.add_argument(
        "--approval-url",
        default=None,
        help="Optional loopback approval URL (http://127.0.0.1:<port>) to check TCP reachability.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as non-zero failure (exit 1) when fail_count == 0 and warn_count > 0.",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `mellyn doctor`."""
    parser = _build_parser()
    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    report = run_doctor(
        config_path=args.config,
        workspace_root=args.workspace,
        audit_log=args.audit_log,
        checkpoint_path=args.checkpoint,
        hmac_key_file=args.hmac_key_file,
        hmac_key_env=args.hmac_key_env,
        approval_url=args.approval_url,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False))
    else:
        _print_report(report, out=sys.stdout)
    if report.fail_count > 0:
        return 2
    if args.strict and report.warn_count > 0:
        return 1
    return 0


__all__ = [
    "DoctorCheck",
    "DoctorReport",
    "main",
    "run_doctor",
]
