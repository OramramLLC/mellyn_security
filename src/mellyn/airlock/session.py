"""
Airlock proxy session state, wire transport helpers, audit recording, and AAD kill-switch lifecycle.

Architectural invariants:
  - Imports ONLY from `mellyn.core`, `mellyn.egress`, and `mellyn.airlock.{framing,models,process}` (+ stdlib).
  - Stdio wire purity: NEVER writes logs, warnings, or tracebacks to `sys.stdout`.
  - Zero explicit `Any`.
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import re
import secrets
import sys
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, TextIO

from mellyn.airlock.framing import (
    AsyncByteReader,
    BoundedLineReader,
    ClientWriter,
    RpcId,
    _jsonrpc_error_bytes,
)
from mellyn.airlock.models import AirlockPolicy
from mellyn.airlock.process import _hard_kill_subprocess, _WindowsJob
from mellyn.core.audit import AuditLedger, redact_core_secrets
from mellyn.core.budgets import InMemoryBudgetTracker
from mellyn.core.normalize import JsonObject, JsonValue, exact_json_bytes, strip_invisible
from mellyn.core.schemas import (
    AAD_CONTAINMENT_CONFIRMED_RULE_ID,
    RedactionRecord,
    Severity,
    ZoneEvent,
)

AAD_EXIT_CODE = 78
INTERNAL_FAULT_EXIT_CODE = 70  # EX_SOFTWARE: a proxy task raised; the session was shut down fail-closed

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603
JSONRPC_POLICY_VIOLATION = -32000
JSONRPC_REQUEST_TIMEOUT = -32001
JSONRPC_AAD_CONTAINMENT_SEVERED = -32099

DEFAULT_REQUEST_TIMEOUT_SECONDS = 30.0
# How long one write to the client may take before the client is treated as gone (it stopped reading stdout).
DEFAULT_CLIENT_WRITE_TIMEOUT_SECONDS = 5.0
DEFAULT_DOWNSTREAM_WRITE_TIMEOUT_SECONDS = 5.0
MAX_STDERR_LINE_BYTES = 4096
# Ids of requests that timed out are remembered (bounded) so a late answer is dropped instead of firing AAD as a
# "spoofed" id, and so the client cannot reuse such an id and receive the old request's late answer.
MAX_EXPIRED_ID_TOMBSTONES = 4096
# `nextCursor` values the server returned on verified `tools/list` pages; only these may be sent back as `cursor`.
MAX_ISSUED_CURSORS = 256
MAX_RECORDED_REDACTED_PAYLOAD_BYTES = 16_384
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

_STDERR_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

type EnforcementMode = Literal["enforce", "observe"]


@dataclass(frozen=True)
class InFlightRequest:
    """Correlation record for one active client-to-server JSON-RPC request."""

    rpc_id: RpcId
    method: str
    started_monotonic: float
    tool_name: str | None = None
    # True for a `tools/list` request that sent a `cursor` (a later page of a paginated listing).
    paginated: bool = False


class AirlockSession:
    """Session state, bounded I/O locks, audit recording, fault shutdown, and AAD containment lifecycle."""

    def __init__(
        self,
        *,
        command: Sequence[str],
        policy: AirlockPolicy,
        ledger: AuditLedger,
        client_reader: AsyncByteReader,
        client_writer: ClientWriter,
        request_timeout_seconds: float = DEFAULT_REQUEST_TIMEOUT_SECONDS,
        allowed_env_keys: Sequence[str] | None = None,
        extra_env: Mapping[str, str] | None = None,
        cwd: Path | None = None,
        err_stream: TextIO | None = None,
        aad_on_malformed_server_frame: bool = False,
        session_id: str | None = None,
        client_write_timeout_seconds: float = DEFAULT_CLIENT_WRITE_TIMEOUT_SECONDS,
        mode: EnforcementMode = "enforce",
        record_redacted_payloads: bool = False,
        opaque_policy_errors: bool = False,
        clock_ns: Callable[[], int] | None = None,
    ) -> None:
        if not command:
            raise ValueError("AirlockProxy requires a non-empty command.")
        if not math.isfinite(request_timeout_seconds) or request_timeout_seconds <= 0:
            raise ValueError("request_timeout_seconds must be a finite positive number.")
        if not math.isfinite(client_write_timeout_seconds) or client_write_timeout_seconds <= 0:
            raise ValueError("client_write_timeout_seconds must be a finite positive number.")
        if session_id is not None and not session_id.strip():
            raise ValueError("session_id cannot be blank.")
        if mode not in ("enforce", "observe"):
            raise ValueError(f"Unsupported enforcement mode: {mode!r}")
        if mode == "observe" and not policy.allow_observe_mode:
            # Observe mode forwards every violation; it needs the reviewed policy's consent, not just a launch flag.
            raise ValueError("Observe mode requires `allow_observe_mode = true` in the AirlockPolicy.")

        self._command = tuple(command)
        self._policy = policy
        self._ledger = ledger
        self._client_reader = client_reader
        self._client_writer = client_writer
        self._request_timeout_seconds = float(request_timeout_seconds)
        self._client_write_timeout_seconds = float(client_write_timeout_seconds)
        self._downstream_write_timeout = float(DEFAULT_DOWNSTREAM_WRITE_TIMEOUT_SECONDS)
        self._allowed_env_keys = None if allowed_env_keys is None else tuple(allowed_env_keys)
        self._extra_env = dict(extra_env) if extra_env is not None else None
        self._cwd = cwd
        self._err_stream: TextIO = sys.stderr if err_stream is None else err_stream
        self._aad_on_malformed_server_frame = aad_on_malformed_server_frame
        self._session_id = session_id if session_id is not None else f"sess-{secrets.token_hex(8)}"
        self._mode: EnforcementMode = mode
        self._record_redacted_payloads = bool(record_redacted_payloads)
        self._opaque_policy_errors = bool(opaque_policy_errors)

        max_client_frame = max(
            [
                self._policy.max_payload_bytes,
                *(
                    rule.max_payload_bytes
                    for rule in self._policy.tool_rules.values()
                    if rule.max_payload_bytes is not None
                ),
            ]
        )
        self._client_frames = BoundedLineReader(self._client_reader, max_bytes=max_client_frame)

        self._proc: asyncio.subprocess.Process | None = None
        # Separate request-ID correlation maps per direction (client->server vs server->client) so identical IDs
        # across directions cannot collide or overwrite each other.
        self._in_flight: dict[RpcId, InFlightRequest] = {}
        self._server_in_flight: dict[RpcId, InFlightRequest] = {}
        self._client_write_lock = asyncio.Lock()
        self._downstream_write_lock = asyncio.Lock()
        self._stop_event = asyncio.Event()
        self._idle_event = asyncio.Event()
        self._idle_event.set()
        self._aad_fired = False
        self._aad_trigger_event_id: str | None = None
        self._aad_trigger_artifact_sha256 = _EMPTY_SHA256
        self._aad_trigger_rpc_id: RpcId | None = None
        self._aad_trigger_tool_name: str | None = None
        self._aad_containment_recorded = False
        self._faulted = False
        self._exit_code = 0
        self._downstream_stdin_closed = False
        self._client_stalled = False
        # Windows Job Object (kill-on-close) holding the downstream; None elsewhere.
        self._job: _WindowsJob | None = None
        self._expired_ids: OrderedDict[RpcId, None] = OrderedDict()
        self._issued_cursors: OrderedDict[str, None] = OrderedDict()
        # Tool names from tools/list responses that passed AgBOM verification; None until the first one does.
        self._verified_tool_names: set[str] | None = None
        self._clock_ns: Callable[[], int] = time.time_ns if clock_ns is None else clock_ns
        # In-memory call budgets reset when the proxy process restarts unless backed by a durable state store.
        self._budget_tracker = InMemoryBudgetTracker()
        self._budget_config = policy.call_budget_config

    @property
    def downstream_pid(self) -> int | None:
        return None if self._proc is None else self._proc.pid

    @property
    def downstream_returncode(self) -> int | None:
        return None if self._proc is None else self._proc.returncode

    @property
    def aad_fired(self) -> bool:
        return self._aad_fired

    @property
    def exit_code(self) -> int:
        return self._exit_code

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def mode(self) -> EnforcementMode:
        return self._mode

    def _observe_metadata(self, extra: JsonObject | None = None, *, would_terminate: bool = False) -> JsonObject:
        meta: JsonObject = {
            "enforcement_mode": "observe",
            "would_block": True,
            "would_terminate": would_terminate,
        }
        if extra:
            meta.update(extra)
        return meta

    def _with_redacted_payload(self, metadata: JsonObject | None, payload: JsonValue) -> JsonObject | None:
        if not self._record_redacted_payloads or payload is None:
            return metadata
        encoded = exact_json_bytes(payload)
        merged: JsonObject = dict(metadata) if metadata else {}
        if len(encoded) <= MAX_RECORDED_REDACTED_PAYLOAD_BYTES:
            merged["redacted_payload"] = payload
        else:
            merged["redacted_payload"] = "[TRUNCATED_REDACTED_PAYLOAD]"
            merged["redacted_payload_bytes"] = len(encoded)
        return merged

    def _log_err(self, message: str) -> None:
        """Write sanitized diagnostic text strictly to `err_stream` (never `stdout`)."""
        clean = _STDERR_CTRL_RE.sub("", strip_invisible(message)).rstrip("\r\n")
        sanitized = redact_core_secrets(clean, canary_tokens=tuple(self._policy.canary_tokens))
        try:
            self._err_stream.write(sanitized + "\n")
            self._err_stream.flush()
        except OSError:
            pass

    def _record_event(
        self,
        *,
        action: str,
        verdict_allow: bool,
        severity: Severity,
        rule_id: str,
        reason: str,
        artifact_sha256: str,
        tool_name: str | None = None,
        request_id: RpcId | None = None,
        redactions: Sequence[RedactionRecord] = (),
        metadata: JsonObject | None = None,
    ) -> str:
        merged_metadata: JsonObject = {"session_id": self._session_id}
        if metadata:
            merged_metadata.update(metadata)
        event = ZoneEvent(
            event_id=f"air-{secrets.token_hex(8)}",
            timestamp_utc=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            zone="airlock",
            action=action,
            verdict_allow=verdict_allow,
            severity=severity,
            rule_id=rule_id,
            reason=reason,
            artifact_sha256=artifact_sha256,
            tool_name=tool_name,
            request_id=request_id,
            redactions=list(redactions),
            metadata=merged_metadata,
        )
        self._ledger.record(event)
        return event.event_id

    async def _write_client_bytes(self, payload: bytes, *, allow_during_aad: bool = False) -> None:
        async with self._client_write_lock:
            if self._client_stalled:
                return
            if (self._aad_fired or self._faulted) and not allow_during_aad:
                return
            try:
                self._client_writer.write(payload)
                await asyncio.wait_for(self._client_writer.drain(), timeout=self._client_write_timeout_seconds)
            except TimeoutError:
                self._handle_client_stall()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

    def _handle_client_stall(self) -> None:
        """The client stopped reading stdout: drop further output and end the session (the downstream is killed)."""
        self._client_stalled = True
        self._log_err(
            f"[airlock] client did not read stdout within {self._client_write_timeout_seconds}s; ending session"
        )
        try:
            self._record_event(
                action="client/write",
                verdict_allow=False,
                severity="BLOCK",
                rule_id="airlock.client_write_stalled",
                reason="Client stopped reading the proxy's stdout; session ended.",
                artifact_sha256=_EMPTY_SHA256,
            )
        except Exception as rec_exc:
            self._log_err(f"[airlock] could not record client stall: {type(rec_exc).__name__}")
        self._request_stop()

    async def _emit_client_error(
        self,
        *,
        rpc_id: RpcId | None,
        code: int,
        message: str,
        data: JsonObject | None = None,
        allow_during_aad: bool = False,
    ) -> None:
        wire_message = message
        wire_data = data
        if self._opaque_policy_errors and self._mode == "enforce" and code == JSONRPC_POLICY_VIOLATION:
            wire_message = "Policy violation: request denied."
            wire_data = None
        frame = _jsonrpc_error_bytes(rpc_id, code, wire_message, data=wire_data)
        await self._write_client_bytes(frame, allow_during_aad=allow_during_aad)

    async def _write_downstream_bytes(self, payload: bytes) -> bool:
        proc = self._proc
        if proc is None or proc.stdin is None or self._downstream_stdin_closed or self._aad_fired or self._faulted:
            return False
        async with self._downstream_write_lock:
            if proc.stdin is None or self._downstream_stdin_closed or self._aad_fired or self._faulted:
                return False
            try:
                proc.stdin.write(payload)
                await asyncio.wait_for(proc.stdin.drain(), timeout=self._downstream_write_timeout)
                return True
            except TimeoutError:
                self._close_downstream_stdin()
                return False
            except (BrokenPipeError, ConnectionResetError, OSError):
                return False

    def _close_downstream_stdin(self) -> None:
        if self._downstream_stdin_closed:
            return
        self._downstream_stdin_closed = True
        proc = self._proc
        if proc is not None and proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass

    def _add_in_flight(self, req: InFlightRequest) -> None:
        self._in_flight[req.rpc_id] = req
        self._idle_event.clear()

    def _pop_in_flight(self, rpc_id: RpcId) -> InFlightRequest | None:
        req = self._in_flight.pop(rpc_id, None)
        if not self._in_flight:
            self._idle_event.set()
        return req

    async def _kill_subprocess(self, proc: asyncio.subprocess.Process, *, job: _WindowsJob | None = None) -> None:
        await _hard_kill_subprocess(proc, job=job)

    async def _contain_downstream(self) -> bool:
        """Sever the downstream input pipe, hard-kill its process group (or job, on Windows) and reap it."""
        self._close_downstream_stdin()
        if self._proc is None:
            return False
        await self._kill_subprocess(self._proc, job=self._job)
        return self._proc.returncode is not None

    def _record_aad_containment_confirmed(self) -> None:
        """
        Append one idempotent post-reap confirmation event linked to the triggering AAD_FIRE event.

        Only writes after a real downstream process has exited (`returncode is not None`) and never prevents
        shutdown if the audit write itself fails.
        """
        if (
            self._aad_containment_recorded
            or not self._aad_fired
            or self._aad_trigger_event_id is None
            or self._proc is None
            or self._proc.returncode is None
        ):
            return
        self._aad_containment_recorded = True
        try:
            self._record_event(
                action="airlock/containment",
                verdict_allow=False,
                severity="INFO",
                rule_id=AAD_CONTAINMENT_CONFIRMED_RULE_ID,
                reason="Downstream MCP server process terminated and reaped after AAD_FIRE.",
                artifact_sha256=self._aad_trigger_artifact_sha256,
                tool_name=self._aad_trigger_tool_name,
                request_id=self._aad_trigger_rpc_id,
                metadata={
                    "trigger_event_id": self._aad_trigger_event_id,
                    "downstream_returncode": self._proc.returncode,
                },
            )
        except Exception as rec_exc:
            self._log_err(f"[airlock AAD_FIRE] containment confirmation write failed ({type(rec_exc).__name__})")

    async def _fail_closed_on_fault(self, task_name: str, exc: BaseException) -> None:
        """
        Shut the whole session down after an unexpected exception in a proxy task: record it (best effort), abort
        in-flight requests, kill the downstream and stop. A half-running airlock (one pump dead, the others still
        going) would silently stop answering, so every task fault ends the session with `INTERNAL_FAULT_EXIT_CODE`.
        """
        if self._faulted or self._aad_fired:
            return  # the kill-switch or fault sequence already running sets the stop event when it finishes
        self._faulted = True
        self._exit_code = INTERNAL_FAULT_EXIT_CODE
        try:
            self._log_err(f"[airlock FAULT] task={task_name} raised {type(exc).__name__}; failing closed")
            try:
                self._record_event(
                    action="airlock/fault",
                    verdict_allow=False,
                    severity="BLOCK",
                    rule_id="airlock.internal_fault",
                    reason=f"Proxy task '{task_name}' raised {type(exc).__name__}; session shut down fail-closed.",
                    artifact_sha256=_EMPTY_SHA256,
                )
            except Exception as rec_exc:  # the ledger itself may be what failed
                self._log_err(f"[airlock FAULT] could not record fault event: {type(rec_exc).__name__}")
            pending = list(self._in_flight)
            self._in_flight.clear()
            self._server_in_flight.clear()
            self._idle_event.set()
            # Contain before notifying: a client that has stopped reading must not delay the kill.
            await self._contain_downstream()
            for rpc_id in pending:
                await self._emit_client_error(
                    rpc_id=rpc_id,
                    code=JSONRPC_INTERNAL_ERROR,
                    message="Airlock internal fault; request aborted and session closed.",
                    allow_during_aad=True,
                )
        finally:
            await self._contain_downstream()
            self._stop_event.set()

    async def _supervised(self, task_name: str, work: Awaitable[None]) -> None:
        try:
            await work
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # any fault must end the session, never leave a pump silently dead
            await self._fail_closed_on_fault(task_name, exc)

    async def _trigger_aad(
        self,
        *,
        action: str,
        rule_id: str,
        reason: str,
        artifact_sha256: str,
        rpc_id: RpcId | None = None,
        tool_name: str | None = None,
        redactions: Sequence[RedactionRecord] = (),
        metadata: JsonObject | None = None,
    ) -> None:
        """
        Execute the AAD containment kill switch sequence:
          1. Synchronously flush & fsync `AAD_FIRE` event to `AuditLedger` (a failed write does not stop step 2).
          2. Close downstream stdin, `SIGKILL` the downstream process group (Windows: terminate its job), reap it,
             and append the linked `airlock.aad_containment_confirmed` completion receipt once reaped.
          3. Only then emit terminal `-32099` (`AAD_CONTAINMENT_SEVERED`) error frames for active `rpc_id`s, each
             bounded by the client write timeout, so a client that stopped reading cannot delay containment.
          4. Stop proxy loop with deterministic exit code `78`.
        """
        if self._aad_fired:
            return
        self._aad_fired = True
        self._exit_code = AAD_EXIT_CODE

        try:
            # 1. Synchronous tamper-evident ledger record first (redacted + fsynced). A failed write must not stop
            #    containment, so it is reported on stderr and the kill sequence continues.
            try:
                self._aad_trigger_event_id = self._record_event(
                    action=action,
                    verdict_allow=False,
                    severity="AAD_FIRE",
                    rule_id=rule_id,
                    reason=reason,
                    artifact_sha256=artifact_sha256,
                    tool_name=tool_name,
                    request_id=rpc_id,
                    redactions=redactions,
                    metadata=metadata,
                )
                self._aad_trigger_artifact_sha256 = artifact_sha256
                self._aad_trigger_rpc_id = rpc_id
                self._aad_trigger_tool_name = tool_name
            except Exception as rec_exc:
                self._log_err(f"[airlock AAD_FIRE] audit write failed ({type(rec_exc).__name__}); containing anyway")
            self._log_err(f"[airlock AAD_FIRE] rule={rule_id} reason={reason}")

            active_ids: list[RpcId] = []
            if rpc_id is not None:
                active_ids.append(rpc_id)
            for pending_id in list(self._in_flight):
                if pending_id not in active_ids:
                    active_ids.append(pending_id)
            self._in_flight.clear()
            self._server_in_flight.clear()
            self._idle_event.set()

            # 2. Contain first: kill and reap the downstream before any client write that could block.
            if await self._contain_downstream():
                self._record_aad_containment_confirmed()

            # 3. Emit terminal -32099 error frame(s).
            for target_id in active_ids:
                await self._emit_client_error(
                    rpc_id=target_id,
                    code=JSONRPC_AAD_CONTAINMENT_SEVERED,
                    message="AAD_CONTAINMENT_SEVERED",
                    data={"rule_id": rule_id},
                    allow_during_aad=True,
                )
        finally:
            # Containment is guaranteed even if anything above raised (no-op if already done).
            if await self._contain_downstream():
                self._record_aad_containment_confirmed()
            # 4. Signal proxy shutdown.
            self._stop_event.set()

    def request_shutdown(self, reason: str = "shutdown requested") -> None:
        """Begin a normal shutdown (used by the CLI's SIGTERM/SIGHUP/SIGINT handlers); the downstream is stopped."""
        if not self._stop_event.is_set():
            self._log_err(f"[airlock] {reason}; shutting down")
            self._request_stop()

    def _request_stop(self) -> None:
        """
        Ask `run()` to shut down, unless the AAD kill switch or a fault shutdown is in progress. Those sequences set
        the stop event themselves once they finish: `run()` cancels the remaining tasks on stop, so stopping early
        (e.g. because killing the downstream made the server pump hit EOF) could cancel the task that is still
        sending the client its terminal `-32099` / `-32603` errors.
        """
        if self._aad_fired or self._faulted:
            return
        self._stop_event.set()
