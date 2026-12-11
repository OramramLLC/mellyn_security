"""
Async fail-closed MCP stdio proxy event loop, CLI entrypoint, and public AirlockProxy facade.

Architectural invariants (per AGENTS.md):
  - Imports ONLY from `mellyn.core`, `mellyn.egress`, and `mellyn.airlock.{framing,handlers,models,process,session}`.
  - Stdio wire purity: NEVER writes logs, warnings, or tracebacks to `sys.stdout`. All diagnostics and sanitized
    downstream `stderr` lines go exclusively to `err_stream` (default `sys.stderr`) or `core.audit.AuditLedger`.
  - Subprocess isolation & containment: delegates spawning/reaping to `mellyn.transport` via `airlock.process`
    (explicit allowlisted env, POSIX process group + Linux `PR_SET_PDEATHSIG`, Windows suspended Job Object).
"""

from __future__ import annotations

import argparse
import asyncio
import math
import os
import queue
import signal
import sys
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO

from pydantic import ValidationError

from mellyn.airlock.framing import (
    DEFAULT_CLI_STDIN_READ_CHUNK_BYTES,
    DEFAULT_CLI_STDIN_READAHEAD_BYTES,
    AsyncByteReader,
    BoundedLineReader,
    BoundedStdinReader,
    ClientWriter,
    RpcId,
    _remember,
)
from mellyn.airlock.handlers import AirlockHandlers
from mellyn.airlock.models import AirlockPolicy, parse_airlock_policy_toml
from mellyn.airlock.process import (
    _hard_kill_subprocess,
    _WindowsJob,
    build_minimal_subprocess_env,
    parse_allow_env_keys,
    spawn_contained_subprocess,
)
from mellyn.airlock.session import (
    _EMPTY_SHA256,
    AAD_EXIT_CODE,
    DEFAULT_CLIENT_WRITE_TIMEOUT_SECONDS,
    DEFAULT_DOWNSTREAM_WRITE_TIMEOUT_SECONDS,
    DEFAULT_REQUEST_TIMEOUT_SECONDS,
    INTERNAL_FAULT_EXIT_CODE,
    JSONRPC_AAD_CONTAINMENT_SEVERED,
    JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_PARSE_ERROR,
    JSONRPC_POLICY_VIOLATION,
    JSONRPC_REQUEST_TIMEOUT,
    MAX_EXPIRED_ID_TOMBSTONES,
    MAX_ISSUED_CURSORS,
    MAX_RECORDED_REDACTED_PAYLOAD_BYTES,
    MAX_STDERR_LINE_BYTES,
    AirlockSession,
    EnforcementMode,
    InFlightRequest,
)
from mellyn.core.audit import AuditLedger
from mellyn.core.audit_signing import (
    AUDIT_CHECKPOINT_PATH_ENV,
    AUDIT_SEAL_ON_CLOSE_ENV,
    FileCheckpointStore,
    load_hmac_signer_from_env,
    load_ledger_key_migration_from_env,
)
from mellyn.core.schemas import SESSION_STARTED_RULE_ID
from mellyn.egress.guards import LEDGER_FILE_SUFFIXES


class AirlockProxy(AirlockHandlers):
    """
    Fail-closed async MCP stdio airlock between an MCP client and a single isolated downstream MCP server.
    """

    async def _kill_subprocess(self, proc: asyncio.subprocess.Process, *, job: _WindowsJob | None = None) -> None:
        # Delegate through the module-level `_hard_kill_subprocess` symbol so test doubles patching it take effect.
        await _hard_kill_subprocess(proc, job=job)

    async def _fail_remaining_in_flight_on_eof(self) -> None:
        if not self._in_flight:
            return
        for rpc_id, req in list(self._in_flight.items()):
            self._pop_in_flight(rpc_id)
            await self._block_and_reply(
                action=req.method,
                rule_id="airlock.downstream_eof",
                reason="Downstream server stdout closed before response arrived.",
                artifact_sha256=_EMPTY_SHA256,
                rpc_id=rpc_id,
                wire_message="Downstream server terminated before completing request.",
                tool_name=req.tool_name,
            )

    async def _wait_idle_or_stopped(self) -> None:
        while not self._stop_event.is_set() and not self._idle_event.is_set():
            idle_task = asyncio.create_task(self._idle_event.wait())
            stop_task = asyncio.create_task(self._stop_event.wait())
            done, pending = await asyncio.wait({idle_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, *done, return_exceptions=True)

    async def _pump_client(self) -> None:
        while not self._stop_event.is_set():
            frame, oversized = await self._client_frames.read_frame()
            if self._stop_event.is_set():
                return
            if oversized:
                await self._handle_oversized_client_frame()
                continue
            if frame is None:
                break
            await self._handle_client_frame(frame)
        if not self._stop_event.is_set():
            await self._wait_idle_or_stopped()
            if not self._stop_event.is_set():
                self._close_downstream_stdin()
                self._request_stop()

    async def _pump_server(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            self._stop_event.set()
            return
        server_frames = BoundedLineReader(proc.stdout, max_bytes=self._policy.max_payload_bytes)
        while not self._stop_event.is_set():
            frame, oversized = await server_frames.read_frame()
            if self._stop_event.is_set():
                return
            if oversized:
                await self._handle_malformed_server_frame(
                    frame_bytes=b"",
                    rule_id="airlock.server_frame_too_large",
                    reason="Downstream server frame exceeded max_payload_bytes and was discarded.",
                )
                continue
            if frame is None:
                break
            await self._handle_server_frame(frame)
        if not self._stop_event.is_set() and not (self._aad_fired or self._faulted):
            await self._fail_remaining_in_flight_on_eof()
            self._request_stop()

    async def _pump_stderr(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            return
        err_frames = BoundedLineReader(proc.stderr, max_bytes=MAX_STDERR_LINE_BYTES)
        while True:
            frame, oversized = await err_frames.read_frame()
            if oversized:
                self._log_err("[downstream stderr] [truncated oversized stderr line]")
                continue
            if frame is None:
                return
            text = frame.decode("utf-8", errors="replace")
            self._log_err(f"[downstream stderr] {text}")

    async def _timeout_watchdog(self) -> None:
        interval = min(0.05, self._request_timeout_seconds / 4.0)
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
                return
            except TimeoutError:
                pass
            now = time.monotonic()
            expired = [
                req
                for req in list(self._in_flight.values())
                if (now - req.started_monotonic) >= self._request_timeout_seconds
            ]
            for req in expired:
                if self._pop_in_flight(req.rpc_id) is None:
                    continue
                _remember(self._expired_ids, req.rpc_id, MAX_EXPIRED_ID_TOMBSTONES)
                await self._block_and_reply(
                    action=req.method,
                    rule_id="airlock.request_timeout",
                    reason=f"Downstream request '{req.method}' exceeded timeout of {self._request_timeout_seconds}s.",
                    artifact_sha256=_EMPTY_SHA256,
                    rpc_id=req.rpc_id,
                    code=JSONRPC_REQUEST_TIMEOUT,
                    wire_message=f"Downstream request '{req.method}' timed out.",
                    tool_name=req.tool_name,
                )

    async def run(self) -> int:
        """Spawn the isolated downstream MCP server, proxy frames until EOF or AAD kill, and return exit code."""
        # Every session's first record states how it was run, so a quiet observe-mode session cannot pass for an
        # enforced one. Written before the downstream exists: if the ledger cannot record this, nothing is started.
        self._record_event(
            action="airlock/session_start",
            verdict_allow=True,
            severity="WARN" if self._mode == "observe" else "INFO",
            rule_id=SESSION_STARTED_RULE_ID,
            reason=(
                "Session started in OBSERVE mode: policy violations are recorded but forwarded, and AAD does not "
                "terminate the downstream."
                if self._mode == "observe"
                else "Session started in enforce mode."
            ),
            artifact_sha256=_EMPTY_SHA256,
            metadata={
                "enforcement_mode": self._mode,
                "policy_id": self._policy.policy_id,
                "record_redacted_payloads": self._record_redacted_payloads,
                "opaque_policy_errors": self._opaque_policy_errors,
            },
        )
        if self._mode == "observe":
            self._log_err(
                "[airlock WARNING] OBSERVE MODE: policy violations are forwarded to the downstream and AAD does not "
                "kill it. Use only in an isolated red-team sandbox with throwaway canaries."
            )
        child_env = build_minimal_subprocess_env(allowed_keys=self._allowed_env_keys, extra_env=self._extra_env)
        cwd_str = str(self._cwd) if self._cwd is not None else None
        self._proc, self._job = await spawn_contained_subprocess(self._command, env=child_env, cwd=cwd_str)

        tasks = (
            asyncio.create_task(self._supervised("client-pump", self._pump_client()), name="airlock-client-pump"),
            asyncio.create_task(self._supervised("server-pump", self._pump_server()), name="airlock-server-pump"),
            asyncio.create_task(self._supervised("stderr-pump", self._pump_stderr()), name="airlock-stderr-pump"),
            asyncio.create_task(
                self._supervised("timeout-watchdog", self._timeout_watchdog()), name="airlock-timeout-watchdog"
            ),
        )
        try:
            await self._stop_event.wait()
            if not self._aad_fired:
                self._close_downstream_stdin()
                try:
                    await asyncio.wait_for(self._proc.wait(), timeout=2.0)
                except TimeoutError:
                    await self._kill_subprocess(self._proc, job=self._job)
            if self._proc.returncode is not None and not tasks[2].done():
                try:
                    await asyncio.wait_for(asyncio.shield(tasks[2]), timeout=0.2)
                except (TimeoutError, asyncio.CancelledError):
                    pass
        finally:
            self._stop_event.set()
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            if self._proc.returncode is None:
                await self._kill_subprocess(self._proc, job=self._job)
            if self._job is not None:
                self._job.close()  # kill-on-close: also ends anything the server left running in its job

        return self._exit_code


def _settle_write(fut: asyncio.Future[None], error: BaseException | None) -> None:
    if fut.done():  # already cancelled by the proxy's client write timeout
        return
    if error is None:
        fut.set_result(None)
    else:
        fut.set_exception(error)


class _BinaryStdoutWriter:
    """
    Write framed JSON-RPC bytes to stdout from a dedicated daemon thread.

    A client that stops reading blocks only this thread, never the event loop, so timeouts and the AAD kill switch keep
    running; `drain()` completes once the bytes are written and the proxy bounds it with its client write timeout.
    Writes go straight to the file descriptor (`os.write`), so a thread stuck on a full pipe never holds the lock of
    `sys.stdout`'s buffer at interpreter exit.
    """

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream
        try:
            self._fd: int | None = stream.fileno()
        except (AttributeError, OSError, ValueError):
            self._fd = None
        self._pending = bytearray()
        self._queue: queue.SimpleQueue[tuple[bytes, asyncio.AbstractEventLoop, asyncio.Future[None]]] = (
            queue.SimpleQueue()
        )
        self._thread = threading.Thread(target=self._run, name="airlock-stdout-writer", daemon=True)
        self._thread.start()

    def _write_all(self, data: bytes) -> None:
        if self._fd is None:
            self._stream.write(data)
            self._stream.flush()
            return
        view = memoryview(data)
        while view:
            written = os.write(self._fd, view)
            view = view[written:]

    def _run(self) -> None:
        while True:
            data, loop, fut = self._queue.get()
            error: BaseException | None = None
            try:
                self._write_all(data)
            except (OSError, ValueError) as exc:
                error = exc
            try:
                loop.call_soon_threadsafe(_settle_write, fut, error)
            except RuntimeError:  # event loop already closed
                return

    def write(self, data: bytes) -> None:
        self._pending.extend(data)

    async def drain(self) -> None:
        if not self._pending:
            return
        data = bytes(self._pending)
        self._pending.clear()
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[None] = loop.create_future()
        self._queue.put((data, loop, fut))
        await fut


async def _run_cli_async(
    *,
    command: Sequence[str],
    policy: AirlockPolicy,
    ledger: AuditLedger,
    request_timeout_seconds: float,
    allowed_env_keys: Sequence[str] | None,
    aad_on_malformed_server_frame: bool,
    session_id: str | None,
    mode: EnforcementMode,
    record_redacted_payloads: bool,
    opaque_policy_errors: bool,
) -> int:
    loop = asyncio.get_running_loop()
    client_reader = BoundedStdinReader(sys.stdin.buffer, loop=loop)
    client_writer = _BinaryStdoutWriter(sys.stdout.buffer)
    proxy = AirlockProxy(
        command=command,
        policy=policy,
        ledger=ledger,
        client_reader=client_reader,
        client_writer=client_writer,
        request_timeout_seconds=request_timeout_seconds,
        allowed_env_keys=allowed_env_keys,
        err_stream=sys.stderr,
        aad_on_malformed_server_frame=aad_on_malformed_server_frame,
        session_id=session_id,
        mode=mode,
        record_redacted_payloads=record_redacted_payloads,
        opaque_policy_errors=opaque_policy_errors,
    )
    if sys.platform != "win32":
        # A client usually stops a server with SIGTERM (or SIGHUP/SIGINT). Run the normal shutdown so the downstream
        # is stopped too; the Linux parent-death signal covers SIGKILL, and on Windows the Job Object does.
        for sig_name in ("SIGTERM", "SIGHUP", "SIGINT"):
            sig = getattr(signal, sig_name, None)
            if isinstance(sig, signal.Signals):
                try:
                    loop.add_signal_handler(sig, proxy.request_shutdown, f"received {sig_name}")
                except (NotImplementedError, RuntimeError, ValueError):
                    pass
    try:
        return await proxy.run()
    finally:
        client_reader.close()


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mellyn-airlock",
        description="Fail-closed async MCP stdio security proxy with AgBOM verification and AAD kill switch.",
    )
    parser.add_argument(
        "--policy",
        required=True,
        type=Path,
        help="Path to TOML AirlockPolicy file.",
    )
    parser.add_argument(
        "--audit-log",
        required=True,
        type=Path,
        help="Path to append-only hash-chained audit.jsonl ledger.",
    )
    parser.add_argument(
        "--checkpoint",
        type=Path,
        default=None,
        help="Optional monotonic audit checkpoint JSON file (defaults to MELLYN_AUDIT_CHECKPOINT_PATH if set).",
    )
    parser.add_argument(
        "--allow-env",
        default=None,
        help="Comma-separated environment variable names additionally permitted inside the downstream subprocess.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_REQUEST_TIMEOUT_SECONDS,
        help=f"Per-request timeout in seconds (default: {DEFAULT_REQUEST_TIMEOUT_SECONDS}).",
    )
    parser.add_argument(
        "--aad-on-malformed-server-frame",
        action="store_true",
        help="Trigger AAD containment kill immediately if the downstream server emits non-JSON stdout.",
    )
    parser.add_argument(
        "--session-id",
        default=None,
        help="Optional session identifier attached to every AuditLedger ZoneEvent.",
    )
    parser.add_argument(
        "--mode",
        choices=("enforce", "observe"),
        default="enforce",
        help="Airlock mode: 'enforce' (default fail-closed) or 'observe' (red-team telemetry pass-through).",
    )
    parser.add_argument(
        "--record-redacted-payloads",
        action="store_true",
        help=(
            "Record request/response payloads (up to 16 KiB each, secrets and canaries redacted) in AuditLedger "
            "metadata, for ALLOWED traffic too and in both modes. File contents and personal data in tool results "
            "will be stored in the audit log."
        ),
    )
    parser.add_argument(
        "--opaque-policy-errors",
        action="store_true",
        help="Suppress rule_id and detailed policy reasons on -32000 client error frames in enforce mode.",
    )
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Downstream MCP server command to spawn (prefix with '--').",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `mellyn-airlock`."""
    parser = _build_cli_parser()
    args = parser.parse_args(argv)

    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        sys.stderr.write("mellyn-airlock: missing downstream MCP server command after '--'.\n")
        return 2
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        sys.stderr.write("mellyn-airlock: --timeout must be a finite positive number of seconds.\n")
        return 2

    try:
        policy_text = args.policy.read_text(encoding="utf-8")
        policy = parse_airlock_policy_toml(policy_text)
    except (OSError, UnicodeDecodeError, ValueError, ValidationError) as exc:
        sys.stderr.write(f"mellyn-airlock: failed to load TOML policy '{args.policy}': {exc}\n")
        return 2
    if args.mode == "observe" and not policy.allow_observe_mode:
        sys.stderr.write(
            "mellyn-airlock: --mode observe requires `allow_observe_mode = true` in the policy "
            f"'{args.policy}'; refusing to run with enforcement off.\n"
        )
        return 2

    try:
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
        ledger = AuditLedger(
            args.audit_log,
            canary_tokens=tuple(policy.canary_tokens),
            signer=signer,
            checkpoint_store=checkpoint_store,
            seal_on_close=seal_on_close,
            record_recovery=seal_on_close,
            key_migration=load_ledger_key_migration_from_env(),
        )
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"mellyn-airlock: failed to open audit ledger '{args.audit_log}': {exc}\n")
        return 2
    # A tool call must never rewrite the policy the proxy enforces or the ledger recording it (with the ledger's
    # lock and moved-aside siblings), even when they sit inside a workspace root.
    owned_entries = [(args.policy, ("",)), (args.audit_log, LEDGER_FILE_SUFFIXES)]
    if checkpoint_store is not None:
        owned_entries.extend(checkpoint_store.owned_files())
    policy = policy.with_owned_files(tuple(owned_entries))

    enf_mode: EnforcementMode = "observe" if args.mode == "observe" else "enforce"
    try:
        allowed_env = parse_allow_env_keys(args.allow_env)
        return asyncio.run(
            _run_cli_async(
                command=command,
                policy=policy,
                ledger=ledger,
                request_timeout_seconds=args.timeout,
                allowed_env_keys=allowed_env,
                aad_on_malformed_server_frame=bool(args.aad_on_malformed_server_frame),
                session_id=args.session_id,
                mode=enf_mode,
                record_redacted_payloads=bool(args.record_redacted_payloads),
                opaque_policy_errors=bool(args.opaque_policy_errors),
            )
        )
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # fail closed; never write tracebacks to stdout
        sys.stderr.write(f"mellyn-airlock: fatal error ({type(exc).__name__}): {exc}\n")
        return INTERNAL_FAULT_EXIT_CODE
    finally:
        try:
            ledger.close()
        except Exception as close_exc:
            sys.stderr.write(
                f"mellyn-airlock: failed to close/seal audit ledger ({type(close_exc).__name__}): {close_exc}\n"
            )


__all__ = [
    "AAD_EXIT_CODE",
    "DEFAULT_CLIENT_WRITE_TIMEOUT_SECONDS",
    "DEFAULT_CLI_STDIN_READ_CHUNK_BYTES",
    "DEFAULT_CLI_STDIN_READAHEAD_BYTES",
    "DEFAULT_DOWNSTREAM_WRITE_TIMEOUT_SECONDS",
    "DEFAULT_REQUEST_TIMEOUT_SECONDS",
    "INTERNAL_FAULT_EXIT_CODE",
    "JSONRPC_AAD_CONTAINMENT_SEVERED",
    "JSONRPC_INTERNAL_ERROR",
    "JSONRPC_INVALID_PARAMS",
    "JSONRPC_INVALID_REQUEST",
    "JSONRPC_PARSE_ERROR",
    "JSONRPC_POLICY_VIOLATION",
    "JSONRPC_REQUEST_TIMEOUT",
    "MAX_EXPIRED_ID_TOMBSTONES",
    "MAX_ISSUED_CURSORS",
    "MAX_RECORDED_REDACTED_PAYLOAD_BYTES",
    "MAX_STDERR_LINE_BYTES",
    "AirlockHandlers",
    "AirlockProxy",
    "AirlockSession",
    "AsyncByteReader",
    "BoundedLineReader",
    "BoundedStdinReader",
    "ClientWriter",
    "EnforcementMode",
    "InFlightRequest",
    "RpcId",
    "build_minimal_subprocess_env",
    "main",
    "parse_allow_env_keys",
]


if __name__ == "__main__":
    raise SystemExit(main())
