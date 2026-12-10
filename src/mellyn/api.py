"""FastAPI HTTP adapter for the Mellyn Security Self-Hosted MCP Tool-Call Authorizer."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import importlib
import itertools
import json
import math
import os
import queue
import socket
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable, Coroutine, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any, Literal, TypeVar

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mellyn.audit import AuditChainError, AuditLogger, LedgerHandle
from mellyn.authorizer import MAX_GRANT_TTL_SECONDS, MAX_GRANT_USES, Authorizer, SessionLimitError
from mellyn.core.audit_signing import (
    ALLOW_EPHEMERAL_AUDIT_ENV,
    AUDIT_CHECKPOINT_PATH_ENV,
    AUDIT_SEAL_ON_CLOSE_ENV,
    FileCheckpointStore,
    load_hmac_signer_from_env,
    load_ledger_key_migration_from_env,
)
from mellyn.core.strict_input import StrictJsonError, parse_content_length, strict_json_loads
from mellyn.credentials import CredentialConfig, CredentialConfigError, Role
from mellyn.egress import check_workspace_root
from mellyn.egress.guards import OwnedFile
from mellyn.legacy_env import check_no_legacy_env
from mellyn.models import RiskSignals, TaintSource, ToolCallRequest, canonical_json
from mellyn.policy import PolicyConfig
from mellyn.state_store import AuthorizerStateStore, SqliteStateStore, StateStoreError
from mellyn.telemetry import AuthorizerTelemetry, render_prometheus, snapshot_to_json
from mellyn.unified_config import load_policy_and_canaries_any as _load_policy_and_canaries

MAX_ARGUMENTS_BYTES = 64 * 1024
MAX_REQUEST_BODY_BYTES = 128 * 1024
DEFAULT_MAX_AGENT_IN_FLIGHT = 64
DEFAULT_MAX_APPROVER_IN_FLIGHT = 16
DEFAULT_QUEUE_TIMEOUT_SECONDS = 10.0

_RAW_BODY_SCOPE_KEY = "_mellyn_raw_body"
_PARSED_JSON_SCOPE_KEY = "_mellyn_parsed_json"
_APPROVER_PRIORITY = 0
_AGENT_PRIORITY = 1
_SHUTDOWN_PRIORITY = 2
_STRICT = ConfigDict(extra="forbid", strict=True)
_T = TypeVar("_T")


async def _reject_json(scope: Scope, receive: Receive, send: Send, status_code: int, detail: str) -> None:
    resp = JSONResponse(status_code=status_code, content={"detail": detail})
    await resp(scope, receive, send)


class _StrictJsonBodyLimitMiddleware:
    """Enforce a pre-parse raw body size cap and reject duplicate keys, NaN/Infinity, and over-deep nesting.

    It runs before authentication, so every rejection here must be a 4xx, never an unhandled exception.
    Parsed JSON is stashed on `scope` so `_PreParsedJsonRoute` skips a duplicate `json.loads` pass downstream.
    """

    def __init__(self, app: ASGIApp, *, max_body_bytes: int = MAX_REQUEST_BODY_BYTES) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method", "").upper() not in ("POST", "PUT", "PATCH"):
            await self.app(scope, receive, send)
            return

        cl_values = [val for name, val in scope.get("headers", ()) if name.lower() == b"content-length"]
        if len(cl_values) > 1:
            await _reject_json(
                scope, receive, send, status.HTTP_400_BAD_REQUEST, "Duplicate Content-Length header is forbidden."
            )
            return
        if len(cl_values) == 1:
            declared_len = parse_content_length(cl_values[0])
            if declared_len is None:
                await _reject_json(scope, receive, send, status.HTTP_400_BAD_REQUEST, "Invalid Content-Length header.")
                return
            if declared_len > self.max_body_bytes:
                await _reject_json(scope, receive, send, 413, "Request body too large.")
                return

        chunks: list[bytes] = []
        total_bytes = 0
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            total_bytes += len(chunk)
            if total_bytes > self.max_body_bytes:
                await _reject_json(scope, receive, send, 413, "Request body too large.")
                return
            if chunk:
                chunks.append(chunk)
            more_body = bool(message.get("more_body", False))

        raw_body = b"".join(chunks)
        scope[_RAW_BODY_SCOPE_KEY] = raw_body
        if raw_body:
            if raw_body.startswith(b"\xef\xbb\xbf") or b"\x00" in raw_body:
                await _reject_json(
                    scope,
                    receive,
                    send,
                    status.HTTP_400_BAD_REQUEST,
                    "Request body must be plain UTF-8 JSON without BOM or NUL bytes.",
                )
                return
            try:
                parsed = strict_json_loads(raw_body)
            except (StrictJsonError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                detail = str(exc) if isinstance(exc, StrictJsonError) else "Malformed UTF-8 JSON request body."
                await _reject_json(scope, receive, send, status.HTTP_400_BAD_REQUEST, detail)
                return
            scope[_PARSED_JSON_SCOPE_KEY] = parsed

        body_sent = False

        async def _replay_receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return await receive()

        await self.app(scope, _replay_receive, send)


class _PreParsedJsonRoute(APIRoute):
    """Attach middleware-validated JSON onto `Request` so FastAPI avoids re-parsing the body."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        original_route_handler = super().get_route_handler()

        async def custom_route_handler(request: Request) -> Response:
            raw_body = request.scope.get(_RAW_BODY_SCOPE_KEY)
            if isinstance(raw_body, bytes):
                request._body = raw_body
            if _PARSED_JSON_SCOPE_KEY in request.scope:
                request._json = request.scope[_PARSED_JSON_SCOPE_KEY]
            return await original_route_handler(request)

        return custom_route_handler


_JOB_PENDING = 0
_JOB_RUNNING = 1
_JOB_CANCELLED = 2


@dataclass(slots=True)
class _WorkItem:
    fn: Callable[[], Any]
    role: Role
    loop: asyncio.AbstractEventLoop
    future: asyncio.Future[Any]
    deadline_monotonic: float
    enqueued_perf: float
    _state: int = _JOB_PENDING
    _state_lock: threading.Lock = field(default_factory=threading.Lock)

    def try_start(self) -> bool:
        """Worker side: claim a pending job for execution. False if the caller already gave up on it."""
        with self._state_lock:
            if self._state != _JOB_PENDING:
                return False
            self._state = _JOB_RUNNING
            return True

    def try_cancel(self) -> bool:
        """Caller side: withdraw a job that has not started. False once `fn()` is running (its effects will land)."""
        with self._state_lock:
            if self._state == _JOB_PENDING:
                self._state = _JOB_CANCELLED
            return self._state == _JOB_CANCELLED


def _settle_result(fut: asyncio.Future[Any], value: Any) -> None:
    if not fut.done():
        fut.set_result(value)


def _settle_exception(fut: asyncio.Future[Any], exc: BaseException) -> None:
    if not fut.done():
        fut.set_exception(exc)


def _settle_cancelled(fut: asyncio.Future[Any]) -> None:
    if not fut.done():
        fut.cancel()


class _SerializedAuthorizerExecutor:
    """
    Bounded, awaited single-worker queue serializing Authorizer/SQLite/fsync operations.

    Invariants:
    - Never fire-and-forget: callers `await` completion before replying.
    - Bounded per-role admissions: `Role.AGENT` cannot starve reserved `Role.APPROVER` capacity (`RSK-07`),
      and `Role.APPROVER` executes at higher priority (`_APPROVER_PRIORITY < _AGENT_PRIORITY`).
    - Ghost-mutation guard: the worker and the waiting caller race for one job state under a lock. A job the caller
      withdrew (timeout or cancellation) never runs `fn()`; a job the worker already started is never reported as
      a fail-closed 503, because its mutation (a grant, a consumed grant, a session) commits regardless. On timeout
      the caller then waits for and returns the job's real outcome, so a client is never told to retry a request
      that took effect (which, for `POST /grants`, would issue a duplicate grant).
    """

    def __init__(
        self,
        *,
        max_agent_in_flight: int = DEFAULT_MAX_AGENT_IN_FLIGHT,
        max_approver_in_flight: int = DEFAULT_MAX_APPROVER_IN_FLIGHT,
        queue_timeout_seconds: float = DEFAULT_QUEUE_TIMEOUT_SECONDS,
        telemetry: AuthorizerTelemetry | None = None,
    ) -> None:
        if max_agent_in_flight <= 0:
            raise ValueError("max_agent_in_flight must be positive.")
        if max_approver_in_flight <= 0:
            raise ValueError("max_approver_in_flight must be positive.")
        if not math.isfinite(queue_timeout_seconds) or queue_timeout_seconds <= 0.0:
            raise ValueError("queue_timeout_seconds must be a finite positive number.")
        self.max_agent_in_flight = max_agent_in_flight
        self.max_approver_in_flight = max_approver_in_flight
        self.queue_timeout_seconds = queue_timeout_seconds
        self._telemetry = telemetry

        self._lock = threading.Lock()
        self._in_flight: dict[Role, int] = {Role.AGENT: 0, Role.APPROVER: 0}
        self._closing = False
        self._started = False
        self._seq = itertools.count()
        self._queue: queue.PriorityQueue[tuple[int, int, _WorkItem | None]] = queue.PriorityQueue()
        self._thread: threading.Thread | None = None

    def _ensure_started_locked(self) -> None:
        if self._started:
            return
        self._started = True
        thread = threading.Thread(
            target=self._worker_loop,
            name="mellyn-authorizer-worker",
            daemon=True,
        )
        self._thread = thread
        thread.start()

    def _worker_loop(self) -> None:
        while True:
            _, _, item = self._queue.get()
            if item is None:
                break
            try:
                if time.monotonic() > item.deadline_monotonic and item.try_cancel():
                    with contextlib.suppress(RuntimeError):
                        item.loop.call_soon_threadsafe(
                            _settle_exception,
                            item.future,
                            TimeoutError("Authorizer queue deadline exceeded."),
                        )
                    continue
                if not item.try_start():
                    with contextlib.suppress(RuntimeError):
                        item.loop.call_soon_threadsafe(_settle_cancelled, item.future)
                    continue
                if self._telemetry is not None:
                    self._telemetry.observe_queue_wait_ms((time.perf_counter() - item.enqueued_perf) * 1000.0)
                try:
                    result = item.fn()
                except BaseException as exc:  # propagate route/domain errors back to awaited future
                    with contextlib.suppress(RuntimeError):
                        item.loop.call_soon_threadsafe(_settle_exception, item.future, exc)
                else:
                    with contextlib.suppress(RuntimeError):
                        item.loop.call_soon_threadsafe(_settle_result, item.future, result)
            finally:
                with self._lock:
                    self._in_flight[item.role] -= 1

    def in_flight_count(self, role: Role | None = None) -> int:
        """Return current admitted + executing count for `role` (or across all roles)."""
        with self._lock:
            if role is None:
                return sum(self._in_flight.values())
            return self._in_flight[role]

    async def run(self, fn: Callable[[], _T], *, role: Role, timeout_seconds: float | None = None) -> _T:
        if role not in (Role.AGENT, Role.APPROVER):
            raise ValueError(f"Unsupported executor role: {role!r}")
        eff_timeout = self.queue_timeout_seconds if timeout_seconds is None else timeout_seconds
        if not math.isfinite(eff_timeout) or eff_timeout <= 0.0:
            raise ValueError("timeout_seconds must be a finite positive number.")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[_T] = loop.create_future()
        now_mono = time.monotonic()
        deadline = now_mono + eff_timeout
        enqueued_perf = time.perf_counter()

        with self._lock:
            if self._closing:
                if self._telemetry is not None:
                    self._telemetry.record_rejection("queue_closing")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Authorizer is shutting down (fail-closed).",
                )
            if role == Role.AGENT and self._in_flight[Role.AGENT] >= self.max_agent_in_flight:
                if self._telemetry is not None:
                    self._telemetry.record_rejection("agent_queue_full")
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Authorizer agent queue saturated; retry later.",
                )
            if role == Role.APPROVER and self._in_flight[Role.APPROVER] >= self.max_approver_in_flight:
                if self._telemetry is not None:
                    self._telemetry.record_rejection("approver_queue_full")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Authorizer approval queue saturated; retry later.",
                )
            self._in_flight[role] += 1
            self._ensure_started_locked()
            priority = _APPROVER_PRIORITY if role == Role.APPROVER else _AGENT_PRIORITY
            item = _WorkItem(
                fn=fn,
                role=role,
                loop=loop,
                future=fut,
                deadline_monotonic=deadline,
                enqueued_perf=enqueued_perf,
            )
            self._queue.put((priority, next(self._seq), item))

        try:
            # shield: a timeout must not cancel `fut`, or a job that already started could no longer report back.
            return await asyncio.wait_for(asyncio.shield(fut), timeout=eff_timeout)
        except TimeoutError as exc:
            if item.try_cancel():
                fut.cancel()  # withdrawn: the worker's later settle becomes a no-op instead of an unread exception
                if self._telemetry is not None:
                    self._telemetry.record_rejection("queue_timeout")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Authorizer worker queue timed out (fail-closed).",
                ) from exc
            # The worker started `fn()` before the deadline: its effects commit, so return its real outcome.
            return await fut
        except asyncio.CancelledError:
            item.try_cancel()
            fut.cancel()  # nobody will read the outcome now; a job already running still completes
            raise

    def close(self, timeout: float = 5.0) -> None:
        thread: threading.Thread | None = None
        with self._lock:
            self._closing = True
            if self._started and self._thread is not None:
                self._queue.put((_SHUTDOWN_PRIORITY, next(self._seq), None))
                thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)


class RiskSignalsPayload(BaseModel):
    model_config = _STRICT

    injection_score: float = Field(default=0.0, ge=0.0, le=1.0)
    dlp_secret_detected: bool = False
    notes: list[str] = Field(default_factory=list, max_length=20)


class AuthorizePayload(BaseModel):
    model_config = _STRICT

    session_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    mcp_server: str | None = Field(default=None, max_length=128)
    mcp_method: Literal["tools/call", "resources/read"] | None = None
    signals: RiskSignalsPayload = Field(default_factory=RiskSignalsPayload)


class TaintPayload(BaseModel):
    model_config = _STRICT

    source_type: str = Field(min_length=1, max_length=64)
    origin: str = Field(min_length=1, max_length=512)


class GrantPayload(BaseModel):
    model_config = _STRICT

    tool_name: str = Field(min_length=1, max_length=128)
    mcp_server: str | None = Field(default=None, max_length=128)
    mcp_method: Literal["tools/call", "resources/read"] | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    approved_by: str = Field(min_length=1, max_length=128)
    ttl_seconds: int = Field(default=900, ge=1, le=MAX_GRANT_TTL_SECONDS)
    max_uses: int = Field(default=1, ge=1, le=MAX_GRANT_USES)


def _canonicalize_arguments(arguments: dict[str, Any]) -> tuple[str, str]:
    try:
        canon = canonical_json(arguments)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    encoded = canon.encode("utf-8")
    if len(encoded) > MAX_ARGUMENTS_BYTES:
        # Literal 413: the named constant differs across Starlette versions.
        raise HTTPException(status_code=413, detail="Tool arguments too large.")
    return canon, hashlib.sha256(encoded).hexdigest()


def _check_arguments_size(arguments: dict[str, Any]) -> None:
    _canonicalize_arguments(arguments)


def create_app(
    workspace_root: Path | None = None,
    policy_config: PolicyConfig | None = None,
    credentials: CredentialConfig | None = None,
    audit_logger: AuditLogger | None = None,
    state_store: AuthorizerStateStore | None = None,
    *,
    owned_files: Sequence[OwnedFile] = (),
    max_agent_in_flight: int = DEFAULT_MAX_AGENT_IN_FLIGHT,
    max_approver_in_flight: int = DEFAULT_MAX_APPROVER_IN_FLIGHT,
    queue_timeout_seconds: float = DEFAULT_QUEUE_TIMEOUT_SECONDS,
    allow_ephemeral_audit: bool = False,
    _owned_sink: IO[str] | LedgerHandle | None = None,
    _owned_state_store: AuthorizerStateStore | None = None,
) -> FastAPI:
    """
    Build the FastAPI application wrapping an Authorizer instance.

    Credentials come from the environment unless passed in. If they are missing or malformed the app
    still starts, but every route except /healthz answers 503 (fail closed).

    `owned_files` names the service's own files (its policy) for the path guard to protect; the Authorizer adds
    the audit ledger's and state database's files itself.
    """
    telemetry = AuthorizerTelemetry()
    executor = _SerializedAuthorizerExecutor(
        max_agent_in_flight=max_agent_in_flight,
        max_approver_in_flight=max_approver_in_flight,
        queue_timeout_seconds=queue_timeout_seconds,
        telemetry=telemetry,
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            try:
                executor.close()
            finally:
                try:
                    if _owned_state_store is not None:
                        _owned_state_store.close()
                finally:
                    if _owned_sink is not None and not _owned_sink.closed:
                        _owned_sink.close()

    # redirect_slashes=False: "/v1/sessions/" is a 404, not a 307 to another route with an empty non-JSON body.
    app = FastAPI(
        title="Mellyn Security MCP Tool-Call Authorizer",
        version="1.0.0",
        lifespan=_lifespan,
        redirect_slashes=False,
    )
    app.router.route_class = _PreParsedJsonRoute
    # Unconditional: a missing `add_middleware` must fail loudly rather than silently drop the body limits.
    app.add_middleware(_StrictJsonBodyLimitMiddleware, max_body_bytes=MAX_REQUEST_BODY_BYTES)
    authorizer = Authorizer(
        workspace_root=workspace_root or Path.cwd(),
        policy_config=policy_config,
        audit_logger=audit_logger,
        state_store=state_store,
        owned_files=owned_files,
        allow_ephemeral_audit=allow_ephemeral_audit,
    )
    authorizer.audit.set_append_observer(telemetry.observe_ledger_append_ms)

    @app.exception_handler(StateStoreError)
    def _handle_state_store_error(_request: Request, _exc: StateStoreError) -> JSONResponse:
        telemetry.record_rejection("state_store_unavailable")
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Authorizer state store unavailable (fail-closed)."},
        )

    loaded: CredentialConfig | None = credentials
    if loaded is None:
        try:
            loaded = CredentialConfig.from_env()
        except CredentialConfigError:
            loaded = None

    def require(role: Role) -> Callable[..., Coroutine[Any, Any, None]]:
        async def dependency(x_mellyn_api_key: str | None = Header(default=None)) -> None:
            if loaded is None:
                telemetry.record_rejection("auth_unconfigured")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Gateway credentials are not configured (fail-closed).",
                )
            if not x_mellyn_api_key:
                telemetry.record_rejection("auth_missing")
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing X-Mellyn-API-Key header.")
            if not loaded.verify(x_mellyn_api_key, role):
                telemetry.record_rejection("auth_forbidden")
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Key is not valid for this route.")

        return dependency

    agent_only = [Depends(require(Role.AGENT))]
    approver_only = [Depends(require(Role.APPROVER))]

    def known_session(session_id: str) -> None:
        if not authorizer.has_session(session_id):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown session.")

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        """Public health check (the only unauthenticated route; never touches the worker queue)."""
        return {"status": "ok", "durable_audit": authorizer.audit.is_durable}

    @app.get("/v1/metrics", dependencies=approver_only)
    async def metrics(request: Request, format: Literal["json", "prometheus"] | None = None) -> Response:
        """Operational telemetry snapshot (Role.APPROVER only; bypasses worker queue and SQLite)."""
        snap = telemetry.snapshot(
            agent_in_flight=executor.in_flight_count(Role.AGENT),
            max_agent_in_flight=executor.max_agent_in_flight,
            approver_in_flight=executor.in_flight_count(Role.APPROVER),
            max_approver_in_flight=executor.max_approver_in_flight,
            active_sessions=authorizer.cached_session_count,
            max_sessions=authorizer.max_sessions,
            ledger_segment_index=authorizer.audit.segment_index,
            ledger_rotations=authorizer.audit.rotation_count,
            ledger_rotation_deferrals=authorizer.audit.rotation_deferrals,
            durable_audit=authorizer.audit.is_durable,
            audit_signed=authorizer.audit.is_signed,
            audit_checkpointed=authorizer.audit.has_checkpoint,
        )
        use_prometheus = format == "prometheus"
        if format is None:
            accept = request.headers.get("accept", "").lower()
            use_prometheus = ("text/plain" in accept or "application/openmetrics-text" in accept) and (
                "application/json" not in accept
            )
        if use_prometheus:
            return Response(
                content=render_prometheus(snap),
                media_type="text/plain; version=0.0.4; charset=utf-8",
            )
        return JSONResponse(content=snapshot_to_json(snap))

    @app.post("/v1/sessions", dependencies=agent_only, status_code=status.HTTP_201_CREATED)
    async def create_session() -> dict[str, Any]:
        def _do_create() -> dict[str, Any]:
            try:
                session_id = authorizer.create_session()
            except SessionLimitError as exc:
                telemetry.record_rejection("session_limit")
                raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
            telemetry.record_session_created()
            return {"session_id": session_id, "tainted": False}

        return await executor.run(_do_create, role=Role.AGENT)

    @app.post("/v1/agent/authorize", dependencies=agent_only)
    async def authorize_tool_call(payload: AuthorizePayload) -> dict[str, Any]:
        args_json, args_sha256 = _canonicalize_arguments(payload.arguments)
        request = ToolCallRequest(
            session_id=payload.session_id,
            tool_name=payload.tool_name,
            arguments=payload.arguments,
            mcp_server=payload.mcp_server,
            mcp_method=payload.mcp_method,
            signals=RiskSignals(
                injection_score=payload.signals.injection_score,
                dlp_secret_detected=payload.signals.dlp_secret_detected,
                notes=tuple(payload.signals.notes),
            ),
        )

        def _do_authorize() -> dict[str, Any]:
            t0 = time.perf_counter()
            result = authorizer.authorize(request, arguments_json=args_json, args_sha256=args_sha256)
            telemetry.observe_authorize_ms((time.perf_counter() - t0) * 1000.0)
            telemetry.record_decision(result.decision.value, result.risk_tier.value)
            return {
                "decision": result.decision.value,
                "risk_tier": result.risk_tier.value,
                "tainted": result.tainted,
                "reasons": list(result.reasons),
                "policy_id": result.policy_id,
                "grant_id": result.grant_id,
                "audit_id": result.audit_id,
            }

        return await executor.run(_do_authorize, role=Role.AGENT)

    @app.post("/v1/sessions/{session_id}/taint", dependencies=agent_only)
    async def taint_session(session_id: str, payload: TaintPayload) -> dict[str, Any]:
        source = TaintSource(source_type=payload.source_type, origin=payload.origin)

        def _do_taint() -> dict[str, Any]:
            known_session(session_id)
            authorizer.mark_tainted(session_id, source)
            telemetry.record_taint()
            return {"session_id": session_id, "tainted": True}

        return await executor.run(_do_taint, role=Role.AGENT)

    @app.post("/v1/sessions/{session_id}/grants", dependencies=approver_only, status_code=status.HTTP_201_CREATED)
    async def create_grant(session_id: str, payload: GrantPayload) -> dict[str, Any]:
        args_json, _ = _canonicalize_arguments(payload.arguments)

        def _do_grant() -> dict[str, Any]:
            known_session(session_id)
            grant = authorizer.issue_grant(
                session_id=session_id,
                tool_name=payload.tool_name,
                mcp_server=payload.mcp_server,
                mcp_method=payload.mcp_method,
                arguments=payload.arguments,
                approved_by=payload.approved_by,
                ttl_seconds=payload.ttl_seconds,
                max_uses=payload.max_uses,
                arguments_json=args_json,
            )
            telemetry.record_grant_issued()
            return {
                "grant_id": grant.grant_id,
                "session_id": grant.session_id,
                "tool_name": grant.tool_name,
                "max_uses": grant.max_uses,
                "expires_at": grant.expires_at.isoformat(),
            }

        return await executor.run(_do_grant, role=Role.APPROVER)

    return app


def _parse_optional_positive_int_env(name: str) -> int | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    if not raw.isascii() or not raw.isdigit():
        raise ValueError(f"{name} must be a positive integer, got {raw!r}.")
    value = int(raw)
    if value < 1:
        raise ValueError(f"{name} must be >= 1, got {value}.")
    return value


def create_app_from_env() -> FastAPI:
    """
    Uvicorn ASGI factory for self-hosted container deployments.

    Reads:
      MELLYN_POLICY_PATH            optional path to a .toml/.json policy file (fails closed on error)
      MELLYN_WORKSPACE_ROOT         optional workspace root directory (defaults to cwd); must be an existing directory
      MELLYN_REQUIRE_WORKSPACE_MOUNT  "1" = refuse to start unless the workspace root is a mount point. Set in
                                    the container image: without the agent's real workspace mounted, the path guard
                                    resolves links against an empty directory and cannot see where they lead.
      MELLYN_AUDIT_LOG_PATH         append-only JSONL file path for redacted audit events (required unless
                                    MELLYN_ALLOW_EPHEMERAL_AUDIT=1; single-writer locked)
      MELLYN_ALLOW_EPHEMERAL_AUDIT  "1" = acknowledge in-memory-only audit when MELLYN_AUDIT_LOG_PATH is unset
      MELLYN_AUDIT_HMAC_KEY         optional >=32-byte HMAC-SHA256 key to sign audit entries and checkpoints
      MELLYN_AUDIT_HMAC_KEY_FILE    optional file holding >=32-byte HMAC-SHA256 key (mutually exclusive with env key)
      MELLYN_AUDIT_CHECKPOINT_PATH  optional monotonic checkpoint JSON path outside the audit log domain
      MELLYN_AUDIT_SEAL_ON_CLOSE    "1"/"0" override for writing a shutdown seal on clean close (auto-enabled if signed)
      MELLYN_AUDIT_ADOPT_UNSIGNED_LEDGER  "1" for ONE restart after first setting an HMAC key: verify the existing
                                    unsigned ledger, archive it (and its checkpoint) aside, and start a signed one
      MELLYN_AUDIT_HMAC_PREVIOUS_KEY_FILE  file holding the previous key for ONE restart after rotating the HMAC
                                    key: the existing ledger must verify under it before it is archived aside
      MELLYN_AUDIT_MAX_BYTES        optional positive byte cap to rotate MELLYN_AUDIT_LOG_PATH into chained segments
      MELLYN_AUDIT_MAX_ENTRIES      optional positive entry cap to rotate MELLYN_AUDIT_LOG_PATH into chained segments
      MELLYN_STATE_DB_PATH          optional SQLite file path for persistent sessions, taint, and single-use grants
    """
    check_no_legacy_env()  # a half-migrated deployment must not start with its old settings silently ignored
    policy_path_raw = os.environ.get("MELLYN_POLICY_PATH", "").strip()
    policy_config: PolicyConfig | None = None
    canary_tokens: tuple[str, ...] = ()
    if policy_path_raw:
        # Either a v1 policy file or a v2 mellyn.toml: `mellyn init --unified` points MELLYN_POLICY_PATH at the latter.
        policy_config, canary_tokens = _load_policy_and_canaries(Path(policy_path_raw))

    workspace_raw = os.environ.get("MELLYN_WORKSPACE_ROOT", "").strip()
    workspace_root = Path(workspace_raw) if workspace_raw else Path.cwd()
    check_workspace_root(workspace_root, require_mount=os.environ.get("MELLYN_REQUIRE_WORKSPACE_MOUNT") == "1")

    max_audit_bytes = _parse_optional_positive_int_env("MELLYN_AUDIT_MAX_BYTES")
    max_audit_entries = _parse_optional_positive_int_env("MELLYN_AUDIT_MAX_ENTRIES")
    allow_ephemeral_raw = os.environ.get(ALLOW_EPHEMERAL_AUDIT_ENV, "").strip()
    if allow_ephemeral_raw not in ("", "0", "1"):
        raise ValueError(f"{ALLOW_EPHEMERAL_AUDIT_ENV} must be '0' or '1', got {allow_ephemeral_raw!r}.")
    seal_env = os.environ.get(AUDIT_SEAL_ON_CLOSE_ENV, "").strip()
    if seal_env not in ("", "0", "1"):
        raise ValueError(f"{AUDIT_SEAL_ON_CLOSE_ENV} must be '0' or '1', got {seal_env!r}.")

    audit_path_raw = os.environ.get("MELLYN_AUDIT_LOG_PATH", "").strip()
    audit_logger: AuditLogger | None = None
    sink: IO[str] | LedgerHandle | None = None
    state_store: SqliteStateStore | None = None
    allow_ephemeral_audit = False
    if audit_path_raw:
        signer = load_hmac_signer_from_env()
        cp_raw = os.environ.get(AUDIT_CHECKPOINT_PATH_ENV, "").strip()
        checkpoint_store = FileCheckpointStore(Path(cp_raw)) if cp_raw else None
        seal_on_close = (seal_env == "1") or (seal_env == "" and signer is not None)
        audit_logger, sink = AuditLogger.open_chained(
            Path(audit_path_raw),
            canary_tokens=canary_tokens,
            source="authorizer",
            exclusive_writer=True,
            max_segment_bytes=max_audit_bytes,
            max_segment_entries=max_audit_entries,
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
                f"mellyn: moved the {kind_label} audit log to {audit_logger.rotated_legacy_path} "
                "and started a new hash-chained log.",
                file=sys.stderr,
            )
    elif allow_ephemeral_raw == "1":
        allow_ephemeral_audit = True
        print(
            f"WARNING: mellyn-authorizer running without MELLYN_AUDIT_LOG_PATH ({ALLOW_EPHEMERAL_AUDIT_ENV}=1): "
            "audit events are kept in memory only and will vanish on restart.",
            file=sys.stderr,
        )
    else:
        raise AuditChainError(
            "MELLYN_AUDIT_LOG_PATH is required for durable audit logging (fail-closed). "
            "Set MELLYN_AUDIT_LOG_PATH to a writable JSONL path, or set "
            f"{ALLOW_EPHEMERAL_AUDIT_ENV}=1 to explicitly acknowledge ephemeral in-memory audit mode."
        )

    try:
        state_db_raw = os.environ.get("MELLYN_STATE_DB_PATH", "").strip()
        if state_db_raw:
            state_store = SqliteStateStore(Path(state_db_raw))
        return create_app(
            workspace_root=workspace_root,
            policy_config=policy_config,
            audit_logger=audit_logger,
            state_store=state_store,
            # The agent must not edit the policy it runs under. The Authorizer adds the ledger and state database;
            # before this the service protected none of its own files.
            owned_files=((Path(policy_path_raw), ("",)),) if policy_path_raw else (),
            allow_ephemeral_audit=allow_ephemeral_audit,
            _owned_sink=sink,
            _owned_state_store=state_store,
        )
    except Exception:
        try:
            if state_store is not None:
                state_store.close()
        finally:
            if sink is not None and not sink.closed:
                sink.close()
        raise


def bind_tcp_nodelay_socket(host: str, port: int, *, backlog: int = 2048) -> socket.socket:
    """
    Bind a listening TCP stream socket with `TCP_NODELAY` set.

    Defensive rather than a speed-up: the socket is created from `getaddrinfo` (`proto=IPPROTO_TCP`), so asyncio
    already enables `TCP_NODELAY` on every accepted connection. The `40 ms` delayed-ACK stall it is sometimes credited
    with fixing comes from clients that do not set `TCP_NODELAY` (see docs/PERFORMANCE_AND_SIZING.md, section 4).
    """
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE)
    if not infos:
        raise OSError(f"Could not resolve listen address {host!r}:{port}.")
    family, socktype, proto, _, sockaddr = infos[0]
    sock = socket.socket(family, socktype, proto)
    try:
        if os.name != "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.bind(sockaddr)
        sock.listen(backlog)
    except Exception:
        sock.close()
        raise
    return sock


def main(argv: list[str] | None = None) -> int:
    """Serve `mellyn.api:create_app_from_env` with Uvicorn over a `TCP_NODELAY`-configured socket."""
    uvicorn = importlib.import_module("uvicorn")

    parser = argparse.ArgumentParser(description="Run the Mellyn Security HTTP Authorizer API server.")
    parser.add_argument("--host", default="127.0.0.1", help="Listen host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8000, help="Listen port (default: 8000).")
    parser.add_argument("--backlog", type=int, default=2048, help="TCP listen backlog (default: 2048).")
    args = parser.parse_args(argv)

    app = create_app_from_env()
    sock = bind_tcp_nodelay_socket(args.host, args.port, backlog=args.backlog)
    try:
        uvicorn.Server(uvicorn.Config(app, host=args.host, port=args.port)).run(sockets=[sock])
    finally:
        sock.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
