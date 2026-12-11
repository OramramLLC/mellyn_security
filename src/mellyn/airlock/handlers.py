"""
Client and server JSON-RPC frame evaluation and filtering handlers for the Airlock proxy.

Architectural invariants:
  - Imports ONLY from `mellyn.core`, `mellyn.egress`, and `mellyn.airlock.{engine,framing,models,session}` (+ stdlib).
  - Stdio wire purity: NEVER writes logs, warnings, or tracebacks to `sys.stdout`.
  - Zero explicit `Any`.
  - Every `evaluate`/`record_event` call completes before forwarding bytes to client or downstream.
"""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Sequence
from typing import Literal

from pydantic import ValidationError

from mellyn.airlock.engine import (
    MAX_OPAQUE_TOKEN_CHARS,
    compute_instructions_pin,
    evaluate_resource_read,
    evaluate_tool_call,
    evaluate_tool_response,
    rpc_id_problem,
    scan_opaque_token,
    scan_rpc_id,
    verify_and_filter_tools_list,
)
from mellyn.airlock.framing import RpcId, _parse_tools_list_result, _remember
from mellyn.airlock.models import (
    JsonRpcErrorResponse,
    JsonRpcNotification,
    JsonRpcRequest,
    JsonRpcSuccessResponse,
    parse_jsonrpc_bytes,
    validate_control_params,
)
from mellyn.airlock.session import (
    _EMPTY_SHA256,
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_PARSE_ERROR,
    JSONRPC_POLICY_VIOLATION,
    MAX_ISSUED_CURSORS,
    AirlockSession,
    InFlightRequest,
)
from mellyn.core.normalize import (
    JsonObject,
    JsonValue,
    as_json_object,
    exact_json_bytes,
    has_invisible_unicode,
)
from mellyn.core.schemas import RedactionRecord, Verdict, dump_json_object
from mellyn.egress.scanner import scan_payload

_ALLOWED_CLIENT_REQUEST_METHODS: frozenset[str] = frozenset({"initialize", "ping", "tools/list"})
_ALLOWED_CLIENT_NOTIFICATIONS: frozenset[str] = frozenset({"notifications/initialized", "notifications/cancelled"})
_HARD_ENFORCED_CALL_RULES: frozenset[str] = frozenset(
    {
        "airlock.request_canonicalization_error",
        "airlock.unsupported_method",
        "airlock.invalid_tool_call_params",
        "airlock.payload_too_large",
        "airlock.invalid_request_id",
    }
)
_HARD_ENFORCED_RESPONSE_RULES: frozenset[str] = frozenset(
    {
        "airlock.response_canonicalization_error",
        "airlock.response_too_large",
        "airlock.invalid_response_id",
    }
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


class AirlockHandlers(AirlockSession):
    """Inbound/outbound JSON-RPC validation, filtering, scanning, and AgBOM handlers."""

    async def _scan_outbound_envelope(
        self,
        *,
        params: JsonObject,
        request_id: RpcId | None,
        method: str | None = None,
    ) -> tuple[bool, bool, str, list[RedactionRecord]]:
        """Return `(ok, is_aad, reason, findings)` for non-`tools/call` outbound requests/notifications."""
        findings: list[RedactionRecord] = []
        canary_hit = False
        blocked_or_secret = False

        if method is not None:
            m_scan = scan_payload(
                method,
                canary_tokens=self._policy.canary_tokens,
                blocked_patterns=self._policy.blocked_patterns,
                entropy_threshold=self._policy.entropy_threshold,
                min_entropy_length=self._policy.min_entropy_length,
            )
            findings.extend(m_scan.findings)
            canary_hit = canary_hit or m_scan.canary_matched
            blocked_or_secret = blocked_or_secret or (not m_scan.clean)

        p_scan = scan_payload(
            params,
            canary_tokens=self._policy.canary_tokens,
            blocked_patterns=self._policy.blocked_patterns,
            entropy_threshold=self._policy.entropy_threshold,
            min_entropy_length=self._policy.min_entropy_length,
        )
        findings.extend(p_scan.findings)
        canary_hit = canary_hit or p_scan.canary_matched
        blocked_or_secret = blocked_or_secret or (not p_scan.clean)

        # Same id scan as the engine uses for tools/call: no high-entropy check, so random string ids pass.
        id_scan = scan_rpc_id(request_id, self._policy)
        if id_scan is not None:
            findings.extend(id_scan.findings)
            canary_hit = canary_hit or id_scan.canary_matched
            blocked_or_secret = blocked_or_secret or (not id_scan.clean)

        if canary_hit:
            return False, True, "Planted canary token detected in outbound MCP frame.", findings
        if (
            has_invisible_unicode(params)
            or (method is not None and has_invisible_unicode(method))
            or (isinstance(request_id, str) and has_invisible_unicode(request_id))
        ):
            return False, False, "Invisible Unicode format/tag characters detected in outbound MCP frame.", findings
        if blocked_or_secret:
            return False, False, "Egress scanner detected secret or blocked pattern in outbound MCP frame.", findings
        return True, False, "Outbound MCP frame permitted.", findings

    def _check_next_cursor(self, value: JsonValue) -> tuple[bool, bool, str, list[RedactionRecord]]:
        """Return `(ok, is_aad, reason, findings)` for a server-supplied `tools/list` `nextCursor`."""
        if not isinstance(value, str) or not value or len(value) > MAX_OPAQUE_TOKEN_CHARS:
            return False, False, f"nextCursor must be a non-empty string of at most {MAX_OPAQUE_TOKEN_CHARS} chars.", []
        if _CONTROL_CHARS_RE.search(value) or has_invisible_unicode(value):
            return False, False, "nextCursor contains control or invisible Unicode characters.", []
        scan = scan_opaque_token(value, self._policy, field_path="$.result.nextCursor")
        if scan.canary_matched:
            return False, True, "Planted canary token detected in tools/list nextCursor.", list(scan.findings)
        if not scan.clean:
            return False, False, "Secret or blocked pattern detected in tools/list nextCursor.", list(scan.findings)
        return True, False, "nextCursor permitted.", []

    async def _block_and_reply(
        self,
        *,
        action: str,
        rule_id: str,
        reason: str,
        artifact_sha256: str,
        rpc_id: RpcId | None,
        code: int = JSONRPC_POLICY_VIOLATION,
        wire_message: str | None = None,
        wire_data: JsonObject | None = None,
        tool_name: str | None = None,
        redactions: Sequence[RedactionRecord] = (),
        metadata: JsonObject | None = None,
        record_request_id: bool = True,
    ) -> None:
        self._record_event(
            action=action,
            verdict_allow=False,
            severity="BLOCK",
            rule_id=rule_id,
            reason=reason,
            artifact_sha256=artifact_sha256,
            tool_name=tool_name,
            request_id=rpc_id if record_request_id else None,
            redactions=redactions,
            metadata=metadata,
        )
        await self._emit_client_error(
            rpc_id=rpc_id,
            code=code,
            message=f"Policy violation ({rule_id}): {reason}" if wire_message is None else wire_message,
            data=wire_data,
        )

    async def _forward_in_flight(self, req: InFlightRequest, wire_bytes: bytes) -> None:
        self._add_in_flight(req)
        if not await self._write_downstream_bytes(wire_bytes):
            self._pop_in_flight(req.rpc_id)
            await self._emit_client_error(
                rpc_id=req.rpc_id,
                code=JSONRPC_POLICY_VIOLATION,
                message="Downstream server stdin is closed.",
            )

    async def _handle_oversized_client_frame(self) -> None:
        await self._block_and_reply(
            action="client/frame",
            rule_id="airlock.client_frame_too_large",
            reason="Client JSON-RPC frame exceeded max_payload_bytes and was discarded.",
            artifact_sha256=_EMPTY_SHA256,
            rpc_id=None,
            wire_message="Policy violation: client JSON-RPC frame exceeds max_payload_bytes.",
            metadata={"max_payload_bytes": self._policy.max_payload_bytes},
            record_request_id=False,
        )

    async def _handle_client_frame(self, frame: bytes) -> None:
        if not frame.strip():
            return
        frame_sha = hashlib.sha256(frame).hexdigest()
        try:
            msg = parse_jsonrpc_bytes(frame)
            # Re-encode up front: JSON allows escapes (e.g. a lone surrogate "\ud800") that decode to a str but
            # cannot be encoded back to UTF-8. Such a frame is malformed, not a reason to crash the client pump.
            wire_bytes = exact_json_bytes(dump_json_object(msg)) + b"\n"
        except (UnicodeDecodeError, ValueError, ValidationError):
            await self._block_and_reply(
                action="client/frame",
                rule_id="airlock.malformed_client_frame",
                reason="Malformed JSON-RPC 2.0 frame received from client.",
                artifact_sha256=frame_sha,
                rpc_id=None,
                code=JSONRPC_PARSE_ERROR,
                wire_message="Parse error: malformed JSON-RPC 2.0 frame.",
                record_request_id=False,
            )
            return

        if isinstance(msg, JsonRpcSuccessResponse | JsonRpcErrorResponse):
            self._record_event(
                action="client/response",
                verdict_allow=False,
                severity="BLOCK",
                rule_id="airlock.client_response_denied",
                reason="Unexpected response frame received from client.",
                artifact_sha256=frame_sha,
                request_id=msg.id,
            )
            return

        wire_sha = hashlib.sha256(wire_bytes[:-1]).hexdigest()

        if isinstance(msg, JsonRpcNotification):
            await self._handle_client_notification(msg, wire_bytes=wire_bytes, wire_sha=wire_sha)
            return

        await self._handle_client_request(msg, wire_bytes=wire_bytes, wire_sha=wire_sha)

    async def _handle_verdicted_client_call(
        self,
        msg: JsonRpcRequest,
        *,
        action: str,
        verdict: Verdict,
        tool_name: str | None = None,
        require_verified_tool: bool = False,
    ) -> bool:
        """
        Apply an engine `Verdict` for `tools/call` or `resources/read`.
        Returns True if the request should be forwarded to downstream, False if blocked/contained.
        """
        if verdict.rule_id in _HARD_ENFORCED_CALL_RULES:
            await self._block_and_reply(
                action=action,
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                artifact_sha256=verdict.artifact_sha256,
                rpc_id=msg.id,
                wire_data={"rule_id": verdict.rule_id},
                tool_name=tool_name,
                redactions=verdict.redactions,
            )
            return False

        unverified = require_verified_tool and (
            self._verified_tool_names is None or tool_name not in self._verified_tool_names
        )

        async def _observe_or_block(
            *,
            severity: Literal["BLOCK", "AAD_FIRE"],
            rule_id: str,
            reason: str,
            redactions: Sequence[RedactionRecord] = (),
            metadata: JsonObject | None = None,
        ) -> bool:
            if self._mode == "observe":
                self._record_event(
                    action=action,
                    verdict_allow=False,
                    severity=severity,
                    rule_id=rule_id,
                    reason=reason,
                    artifact_sha256=verdict.artifact_sha256,
                    tool_name=tool_name,
                    request_id=msg.id,
                    redactions=redactions,
                    metadata=self._with_redacted_payload(
                        self._observe_metadata(extra=metadata, would_terminate=(severity == "AAD_FIRE")),
                        verdict.redacted_payload,
                    ),
                )
                return True
            if severity == "AAD_FIRE":
                await self._trigger_aad(
                    action=action,
                    rule_id=rule_id,
                    reason=reason,
                    artifact_sha256=verdict.artifact_sha256,
                    rpc_id=msg.id,
                    tool_name=tool_name,
                    redactions=redactions,
                    metadata=metadata,
                )
            else:
                await self._block_and_reply(
                    action=action,
                    rule_id=rule_id,
                    reason=reason,
                    artifact_sha256=verdict.artifact_sha256,
                    rpc_id=msg.id,
                    wire_data={"rule_id": rule_id},
                    tool_name=tool_name,
                    redactions=redactions,
                    metadata=metadata,
                )
            return False

        observe_recorded_violation = False
        if verdict.severity == "AAD_FIRE":
            if not await _observe_or_block(
                severity="AAD_FIRE",
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                redactions=verdict.redactions,
                metadata=self._with_redacted_payload(None, verdict.redacted_payload),
            ):
                return False
            observe_recorded_violation = True
        elif not verdict.verdict_allow:
            if not await _observe_or_block(
                severity="BLOCK",
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                redactions=verdict.redactions,
                metadata=self._with_redacted_payload(None, verdict.redacted_payload),
            ):
                return False
            observe_recorded_violation = True
        elif unverified:
            not_verified_reason = (
                "No tools/list response has passed AgBOM pin verification in this session yet."
                if self._verified_tool_names is None
                else f"Tool '{tool_name}' was not in the verified tools/list manifest."
            )
            if not await _observe_or_block(
                severity="BLOCK",
                rule_id="airlock.tool_not_verified",
                reason=not_verified_reason,
            ):
                return False
            observe_recorded_violation = True

        if self._budget_config.is_active:
            budget_tool_key = tool_name if (action == "tools/call" and tool_name is not None) else action
            budget_res = self._budget_tracker.reserve(
                self._session_id,
                budget=self._budget_config,
                tool_key=budget_tool_key,
                now_us=self._clock_ns() // 1_000,
                observe_only=(self._mode == "observe"),
            )
            if not budget_res.allowed:
                budget_meta: JsonObject = {
                    "budget_kind": budget_res.exceeded_kind,
                    "session_calls": budget_res.session_calls,
                    "tool_calls": budget_res.tool_calls,
                    "burst_calls": budget_res.burst_calls,
                    "limit": budget_res.limit,
                }
                if self._mode == "observe":
                    budget_meta["observed_budget_exceeded"] = True
                return await _observe_or_block(
                    severity="BLOCK",
                    rule_id=budget_res.rule_id or "budget.exceeded",
                    reason=budget_res.reason,
                    metadata=self._with_redacted_payload(budget_meta, verdict.redacted_payload),
                )

        if observe_recorded_violation:
            return True

        self._record_event(
            action=action,
            verdict_allow=True,
            severity="INFO",
            rule_id=verdict.rule_id,
            reason=verdict.reason,
            artifact_sha256=verdict.artifact_sha256,
            tool_name=tool_name,
            request_id=msg.id,
            metadata=self._with_redacted_payload(None, verdict.redacted_payload),
        )
        return True

    async def _handle_server_violation(
        self,
        *,
        action: str,
        severity: Literal["BLOCK", "AAD_FIRE"],
        rule_id: str,
        reason: str,
        artifact_sha256: str,
        rpc_id: RpcId,
        tool_name: str | None = None,
        redactions: Sequence[RedactionRecord] = (),
        redacted_payload: JsonValue = None,
        already_observed: bool = False,
    ) -> bool:
        """
        Apply a downstream response policy/scanner/AgBOM verdict.
        Returns True when the response was blocked or triggered AAD containment (`enforce` mode),
        or False in `observe` mode after recording the violation once so execution may continue.
        """
        if self._mode == "observe":
            if not already_observed:
                self._record_event(
                    action=action,
                    verdict_allow=False,
                    severity=severity,
                    rule_id=rule_id,
                    reason=reason,
                    artifact_sha256=artifact_sha256,
                    tool_name=tool_name,
                    request_id=rpc_id,
                    redactions=redactions,
                    metadata=self._with_redacted_payload(
                        self._observe_metadata(would_terminate=(severity == "AAD_FIRE")),
                        redacted_payload,
                    ),
                )
            return False

        meta = self._with_redacted_payload(None, redacted_payload)
        if severity == "AAD_FIRE":
            await self._trigger_aad(
                action=action,
                rule_id=rule_id,
                reason=reason,
                artifact_sha256=artifact_sha256,
                rpc_id=rpc_id,
                tool_name=tool_name,
                redactions=redactions,
                metadata=meta,
            )
            return True

        await self._block_and_reply(
            action=action,
            rule_id=rule_id,
            reason=reason,
            artifact_sha256=artifact_sha256,
            rpc_id=rpc_id,
            wire_data={"rule_id": rule_id},
            tool_name=tool_name,
            redactions=redactions,
            metadata=meta,
        )
        return True

    async def _handle_notification_violation(
        self,
        *,
        msg: JsonRpcNotification,
        wire_bytes: bytes,
        wire_sha: str,
        severity: Literal["BLOCK", "AAD_FIRE"],
        rule_id: str,
        reason: str,
        redactions: Sequence[RedactionRecord] = (),
    ) -> None:
        if self._mode == "observe":
            self._record_event(
                action=msg.method,
                verdict_allow=False,
                severity=severity,
                rule_id=rule_id,
                reason=reason,
                artifact_sha256=wire_sha,
                redactions=redactions,
                metadata=self._observe_metadata(would_terminate=(severity == "AAD_FIRE")),
            )
            await self._write_downstream_bytes(wire_bytes)
            return
        if severity == "AAD_FIRE":
            await self._trigger_aad(
                action=msg.method,
                rule_id=rule_id,
                reason=reason,
                artifact_sha256=wire_sha,
                redactions=redactions,
            )
            return
        self._record_event(
            action=msg.method,
            verdict_allow=False,
            severity="BLOCK",
            rule_id=rule_id,
            reason=reason,
            artifact_sha256=wire_sha,
            redactions=redactions,
        )

    async def _handle_client_notification(
        self,
        msg: JsonRpcNotification,
        *,
        wire_bytes: bytes,
        wire_sha: str,
    ) -> None:
        if len(wire_bytes) - 1 > self._policy.max_payload_bytes:
            self._record_event(
                action=msg.method,
                verdict_allow=False,
                severity="BLOCK",
                rule_id="airlock.payload_too_large",
                reason="Client notification exceeded max_payload_bytes.",
                artifact_sha256=wire_sha,
            )
            return
        ok, is_aad, reason, findings = await self._scan_outbound_envelope(
            params=msg.params,
            request_id=None,
            method=msg.method,
        )
        if is_aad:
            await self._handle_notification_violation(
                msg=msg,
                wire_bytes=wire_bytes,
                wire_sha=wire_sha,
                severity="AAD_FIRE",
                rule_id="egress.canary_exfiltration",
                reason=reason,
                redactions=findings,
            )
            return
        if msg.method not in _ALLOWED_CLIENT_NOTIFICATIONS:
            await self._handle_notification_violation(
                msg=msg,
                wire_bytes=wire_bytes,
                wire_sha=wire_sha,
                severity="BLOCK",
                rule_id="airlock.notification_not_allowed",
                reason=f"Client notification method '{msg.method}' is not allowlisted.",
            )
            return
        if (param_err := validate_control_params(msg.method, msg.params)) is not None:
            await self._handle_notification_violation(
                msg=msg,
                wire_bytes=wire_bytes,
                wire_sha=wire_sha,
                severity="BLOCK",
                rule_id="airlock.invalid_control_params",
                reason=param_err,
            )
            return
        if not ok:
            await self._handle_notification_violation(
                msg=msg,
                wire_bytes=wire_bytes,
                wire_sha=wire_sha,
                severity="BLOCK",
                rule_id="airlock.outbound_notification_blocked",
                reason=reason,
                redactions=findings,
            )
            return
        self._record_event(
            action=msg.method,
            verdict_allow=True,
            severity="INFO",
            rule_id="airlock.notification_allowed",
            reason=f"Forwarded allowlisted client notification '{msg.method}'.",
            artifact_sha256=wire_sha,
        )
        await self._write_downstream_bytes(wire_bytes)

    async def _handle_control_request_violation(
        self,
        *,
        msg: JsonRpcRequest,
        wire_sha: str,
        severity: Literal["BLOCK", "AAD_FIRE"],
        rule_id: str,
        reason: str,
        code: int = JSONRPC_POLICY_VIOLATION,
        wire_message: str | None = None,
        wire_data: JsonObject | None = None,
        redactions: Sequence[RedactionRecord] = (),
        already_observed: bool = False,
    ) -> tuple[bool, bool]:
        if self._mode == "observe":
            if not already_observed:
                self._record_event(
                    action=msg.method,
                    verdict_allow=False,
                    severity=severity,
                    rule_id=rule_id,
                    reason=reason,
                    artifact_sha256=wire_sha,
                    request_id=msg.id,
                    redactions=redactions,
                    metadata=self._observe_metadata(would_terminate=(severity == "AAD_FIRE")),
                )
            return False, True
        if severity == "AAD_FIRE":
            await self._trigger_aad(
                action=msg.method,
                rule_id=rule_id,
                reason=reason,
                artifact_sha256=wire_sha,
                rpc_id=msg.id,
                redactions=redactions,
            )
            return True, False
        await self._block_and_reply(
            action=msg.method,
            rule_id=rule_id,
            reason=reason,
            artifact_sha256=wire_sha,
            rpc_id=msg.id,
            code=code,
            wire_message=wire_message,
            wire_data=wire_data,
            redactions=redactions,
        )
        return True, False

    async def _handle_client_request(
        self,
        msg: JsonRpcRequest,
        *,
        wire_bytes: bytes,
        wire_sha: str,
    ) -> None:
        # Bound every request id the same way the engine does for tools/call, so no method lets bulk data leave
        # through the id (the downstream would echo it back, but the request itself is already egress).
        if (id_problem := rpc_id_problem(msg.id)) is not None:
            await self._block_and_reply(
                action=msg.method,
                rule_id="airlock.invalid_request_id",
                reason=id_problem,
                artifact_sha256=wire_sha,
                rpc_id=None,
                code=JSONRPC_INVALID_REQUEST,
                wire_message=f"Invalid request: {id_problem}",
                record_request_id=False,
            )
            return

        if msg.id in self._expired_ids:
            await self._block_and_reply(
                action=msg.method,
                rule_id="airlock.expired_rpc_id_reused",
                reason="Request id belongs to a timed-out request that the server may still answer.",
                artifact_sha256=wire_sha,
                rpc_id=msg.id,
                wire_message="Policy violation: this id was used by a request that timed out; use a new id.",
            )
            return

        if msg.id in self._in_flight:
            await self._block_and_reply(
                action=msg.method,
                rule_id="airlock.duplicate_rpc_id",
                reason="Duplicate active JSON-RPC request id rejected.",
                artifact_sha256=wire_sha,
                rpc_id=msg.id,
                wire_message="Policy violation: duplicate in-flight JSON-RPC id.",
            )
            return

        if msg.method == "tools/call":
            raw_name = msg.params.get("name")
            tool_name = raw_name if isinstance(raw_name, str) else None
            verdict = evaluate_tool_call(msg, self._policy)
            if not await self._handle_verdicted_client_call(
                msg, action="tools/call", verdict=verdict, tool_name=tool_name, require_verified_tool=True
            ):
                return
            await self._forward_in_flight(
                InFlightRequest(
                    rpc_id=msg.id, method="tools/call", started_monotonic=time.monotonic(), tool_name=tool_name
                ),
                wire_bytes,
            )
            return

        if msg.method == "resources/read" and self._policy.allow_resources_read:
            verdict = evaluate_resource_read(msg, self._policy)
            if not await self._handle_verdicted_client_call(
                msg, action="resources/read", verdict=verdict, tool_name=None, require_verified_tool=False
            ):
                return
            await self._forward_in_flight(
                InFlightRequest(rpc_id=msg.id, method="resources/read", started_monotonic=time.monotonic()),
                wire_bytes,
            )
            return

        if len(wire_bytes) - 1 > self._policy.max_payload_bytes:
            await self._block_and_reply(
                action=msg.method,
                rule_id="airlock.payload_too_large",
                reason=f"Request size {len(wire_bytes) - 1} exceeds limit of {self._policy.max_payload_bytes} bytes.",
                artifact_sha256=wire_sha,
                rpc_id=msg.id,
                wire_message="Policy violation: request exceeds max_payload_bytes.",
            )
            return

        paginated = False
        issued_cursor = False
        scan_params = msg.params
        if msg.method == "tools/list" and "cursor" in msg.params:
            cursor = msg.params["cursor"]
            if isinstance(cursor, str) and cursor in self._issued_cursors:
                issued_cursor = True
                paginated = True
                scan_params = {key: value for key, value in msg.params.items() if key != "cursor"}

        ok, is_aad, reason, findings = await self._scan_outbound_envelope(
            params=scan_params,
            request_id=msg.id,
            method=msg.method,
        )
        observed_violation = False
        if is_aad:
            stopped, observed_violation = await self._handle_control_request_violation(
                msg=msg,
                wire_sha=wire_sha,
                severity="AAD_FIRE",
                rule_id="egress.canary_exfiltration",
                reason=reason,
                redactions=findings,
                already_observed=observed_violation,
            )
            if stopped:
                return

        allowed_methods = (
            _ALLOWED_CLIENT_REQUEST_METHODS | {"resources/list", "resources/read"}
            if self._policy.allow_resources_read
            else _ALLOWED_CLIENT_REQUEST_METHODS
        )
        if msg.method not in allowed_methods:
            stopped, observed_violation = await self._handle_control_request_violation(
                msg=msg,
                wire_sha=wire_sha,
                severity="BLOCK",
                rule_id="airlock.method_not_allowed",
                reason=f"JSON-RPC method '{msg.method}' is not allowlisted.",
                wire_message=f"Policy violation: method '{msg.method}' is not permitted.",
                already_observed=observed_violation,
            )
            if stopped:
                return

        if (param_err := validate_control_params(msg.method, msg.params)) is not None:
            stopped, observed_violation = await self._handle_control_request_violation(
                msg=msg,
                wire_sha=wire_sha,
                severity="BLOCK",
                rule_id="airlock.invalid_control_params",
                reason=param_err,
                code=JSONRPC_INVALID_PARAMS,
                wire_message=f"Invalid params (airlock.invalid_control_params): {param_err}",
                wire_data={"rule_id": "airlock.invalid_control_params"},
                already_observed=observed_violation,
            )
            if stopped:
                return

        if msg.method == "tools/list" and "cursor" in msg.params and not issued_cursor:
            # A cursor is opaque server data; the client may only echo back one the server issued on a verified
            # page. Anything else would be a free-form channel out of the airlock.
            stopped, observed_violation = await self._handle_control_request_violation(
                msg=msg,
                wire_sha=wire_sha,
                severity="BLOCK",
                rule_id="airlock.unknown_cursor",
                reason="tools/list cursor was not issued by the server on a verified page.",
                wire_message="Policy violation: unknown tools/list cursor.",
                already_observed=observed_violation,
            )
            if stopped:
                return
            paginated = True

        if not is_aad and not ok:
            stopped, observed_violation = await self._handle_control_request_violation(
                msg=msg,
                wire_sha=wire_sha,
                severity="BLOCK",
                rule_id="airlock.outbound_request_blocked",
                reason=reason,
                wire_message=f"Policy violation: {reason}",
                redactions=findings,
                already_observed=observed_violation,
            )
            if stopped:
                return

        if not observed_violation:
            self._record_event(
                action=msg.method,
                verdict_allow=True,
                severity="INFO",
                rule_id="airlock.request_allowed",
                reason=f"Forwarded allowlisted MCP request '{msg.method}'.",
                artifact_sha256=wire_sha,
                request_id=msg.id,
            )
        await self._forward_in_flight(
            InFlightRequest(rpc_id=msg.id, method=msg.method, started_monotonic=time.monotonic(), paginated=paginated),
            wire_bytes,
        )

    async def _handle_malformed_server_frame(
        self,
        *,
        frame_bytes: bytes,
        rule_id: str,
        reason: str,
    ) -> None:
        sha = hashlib.sha256(frame_bytes).hexdigest()
        meta: JsonObject = {"byte_length": len(frame_bytes)}
        self._log_err(f"[airlock server protocol warning] {reason}")
        if self._aad_on_malformed_server_frame:
            await self._trigger_aad(
                action="downstream/stdout",
                rule_id=rule_id,
                reason=reason,
                artifact_sha256=sha,
                metadata=meta,
            )
            return
        self._record_event(
            action="downstream/stdout",
            verdict_allow=False,
            severity="BLOCK",
            rule_id=rule_id,
            reason=reason,
            artifact_sha256=sha,
            metadata=meta,
        )

    async def _block_hard_response_verdict(
        self, *, in_flight: InFlightRequest, rpc_id: RpcId, verdict: Verdict
    ) -> None:
        await self._block_and_reply(
            action=in_flight.method,
            rule_id=verdict.rule_id,
            reason=verdict.reason,
            artifact_sha256=verdict.artifact_sha256,
            rpc_id=rpc_id,
            wire_data={"rule_id": verdict.rule_id},
            tool_name=in_flight.tool_name,
            redactions=verdict.redactions,
        )

    async def _process_initialize_response(
        self,
        *,
        msg: JsonRpcSuccessResponse,
        resp_verdict: Verdict,
        observed_violation: bool,
    ) -> tuple[bool, JsonRpcSuccessResponse, Verdict, bool]:
        if not isinstance(msg.result, dict) or "instructions" not in msg.result:
            return False, msg, resp_verdict, observed_violation
        # `instructions` is free text the model reads, outside the AgBOM tool pins: forward it only when pinned.
        instructions = msg.result["instructions"]
        pin = self._policy.instructions_sha256
        pin_matches = isinstance(instructions, str) and compute_instructions_pin(instructions) == pin
        if pin is not None and not pin_matches:
            stopped = await self._handle_server_violation(
                action="initialize",
                severity="AAD_FIRE",
                rule_id="airlock.instructions_pin_mismatch",
                reason="Server initialize instructions do not match the pinned instructions_sha256 (rug pull).",
                artifact_sha256=resp_verdict.artifact_sha256,
                rpc_id=msg.id,
                redacted_payload=resp_verdict.redacted_payload,
                already_observed=observed_violation,
            )
            return stopped, msg, resp_verdict, True
        if pin is None and self._mode == "enforce":
            stripped: JsonObject = {k: v for k, v in msg.result.items() if k != "instructions"}
            forward_msg = JsonRpcSuccessResponse(jsonrpc="2.0", id=msg.id, result=stripped)
            new_verdict = evaluate_tool_response(forward_msg, self._policy)
            self._record_event(
                action="initialize",
                verdict_allow=True,
                severity="WARN",
                rule_id="airlock.instructions_stripped",
                reason="Server initialize instructions are not pinned (instructions_sha256) and were removed.",
                artifact_sha256=new_verdict.artifact_sha256,
                request_id=msg.id,
            )
            return False, forward_msg, new_verdict, observed_violation
        return False, msg, resp_verdict, observed_violation

    async def _process_tools_list_response(
        self,
        *,
        msg: JsonRpcSuccessResponse,
        resp_verdict: Verdict,
        observed_violation: bool,
    ) -> tuple[bool, JsonRpcSuccessResponse, Verdict, set[str] | None, str | None, bool]:
        try:
            parsed_tools = _parse_tools_list_result(msg.result)
        except (ValueError, ValidationError) as exc:
            stopped = await self._handle_server_violation(
                action="tools/list",
                severity="AAD_FIRE",
                rule_id="airlock.invalid_tools_list_manifest",
                reason=f"Invalid tools/list manifest from downstream server: {exc}",
                artifact_sha256=resp_verdict.artifact_sha256,
                rpc_id=msg.id,
                redacted_payload=resp_verdict.redacted_payload,
                already_observed=observed_violation,
            )
            return stopped, msg, resp_verdict, None, None, True

        pin_verdict, kept_tools, stripped_names = verify_and_filter_tools_list(parsed_tools, self._policy)
        if pin_verdict.severity == "AAD_FIRE" or not pin_verdict.verdict_allow:
            sev: Literal["BLOCK", "AAD_FIRE"] = "AAD_FIRE" if pin_verdict.severity == "AAD_FIRE" else "BLOCK"
            stopped = await self._handle_server_violation(
                action="tools/list",
                severity=sev,
                rule_id=pin_verdict.rule_id,
                reason=pin_verdict.reason,
                artifact_sha256=pin_verdict.artifact_sha256,
                rpc_id=msg.id,
                redacted_payload=pin_verdict.redacted_payload,
                already_observed=observed_violation,
            )
            if stopped:
                return True, msg, resp_verdict, None, None, True
            observed_violation = True
            forwarded_tools = list(parsed_tools)
        else:
            forwarded_tools = kept_tools
            if stripped_names:
                stripped_list: list[JsonValue] = list(stripped_names)
                self._record_event(
                    action="tools/list",
                    verdict_allow=True,
                    severity="WARN",
                    rule_id=pin_verdict.rule_id,
                    reason=pin_verdict.reason,
                    artifact_sha256=pin_verdict.artifact_sha256,
                    request_id=msg.id,
                    metadata={
                        "stripped_tool_count": len(stripped_names),
                        "stripped_tools": stripped_list,
                    },
                )

        # Forward verified (or observed) tools plus nextCursor; extra unpinned keys are dropped in enforce.
        raw_result = as_json_object(msg.result)  # `_parse_tools_list_result` accepted it as an object
        tools_wire: list[JsonValue] = [tool.wire_dict() for tool in forwarded_tools]
        rebuilt: JsonObject = {"tools": tools_wire}
        next_cursor = raw_result.get("nextCursor")
        issued_cursor: str | None = None
        if next_cursor is not None:
            cursor_ok, cursor_aad, cursor_reason, cursor_findings = self._check_next_cursor(next_cursor)
            if cursor_aad or not cursor_ok:
                cursor_sev: Literal["BLOCK", "AAD_FIRE"] = "AAD_FIRE" if cursor_aad else "BLOCK"
                cursor_rule = "egress.response_canary_detected" if cursor_aad else "airlock.invalid_next_cursor"
                stopped = await self._handle_server_violation(
                    action="tools/list",
                    severity=cursor_sev,
                    rule_id=cursor_rule,
                    reason=cursor_reason,
                    artifact_sha256=resp_verdict.artifact_sha256,
                    rpc_id=msg.id,
                    redactions=cursor_findings,
                    redacted_payload=resp_verdict.redacted_payload,
                    already_observed=observed_violation,
                )
                if stopped:
                    return True, msg, resp_verdict, None, None, True
                observed_violation = True
            if isinstance(next_cursor, str):
                rebuilt["nextCursor"] = next_cursor
                issued_cursor = next_cursor

        dropped_keys = [key for key in raw_result if key not in ("tools", "nextCursor")]
        if dropped_keys:
            self._record_event(
                action="tools/list",
                verdict_allow=True,
                severity="WARN",
                rule_id="airlock.tools_list_extra_keys_stripped",
                reason="Unpinned keys in the tools/list result were removed before forwarding.",
                artifact_sha256=resp_verdict.artifact_sha256,
                request_id=msg.id,
                metadata={"dropped_key_count": len(dropped_keys)},
            )
        forward_msg = JsonRpcSuccessResponse(jsonrpc="2.0", id=msg.id, result=rebuilt)
        # Re-scan what will actually be forwarded. The cursor was checked above without the entropy detector
        # (it is a legitimately random token), so it is left out of this scan.
        new_verdict = evaluate_tool_response(
            JsonRpcSuccessResponse(jsonrpc="2.0", id=msg.id, result={"tools": tools_wire}), self._policy
        )
        return (
            False,
            forward_msg,
            new_verdict,
            {tool.name for tool in forwarded_tools},
            issued_cursor,
            observed_violation,
        )

    async def _handle_server_frame(self, frame: bytes) -> None:
        if not frame.strip():
            return
        frame_sha = hashlib.sha256(frame).hexdigest()
        try:
            msg = parse_jsonrpc_bytes(frame)
        except (UnicodeDecodeError, ValueError, ValidationError):
            await self._handle_malformed_server_frame(
                frame_bytes=frame,
                rule_id="airlock.server_malformed_frame",
                reason="Downstream server emitted non-JSON or invalid JSON-RPC 2.0 line on stdout.",
            )
            return

        if isinstance(msg, JsonRpcRequest):
            # Server-initiated requests (sampling/roots/elicitation) occupy their own direction map, never touching
            # client-to-server `self._in_flight` even if request IDs numerically match.
            self._record_event(
                action=f"downstream/{msg.method}",
                verdict_allow=False,
                severity="BLOCK",
                rule_id="airlock.server_request_denied",
                reason="Unsolicited downstream server-to-client JSON-RPC request dropped.",
                artifact_sha256=frame_sha,
                request_id=msg.id,
            )
            return

        if isinstance(msg, JsonRpcNotification):
            self._record_event(
                action=f"downstream/{msg.method}",
                verdict_allow=False,
                severity="WARN",
                rule_id="airlock.server_notification_dropped",
                reason="Downstream server notification suppressed.",
                artifact_sha256=frame_sha,
            )
            return

        if isinstance(msg, JsonRpcErrorResponse) and msg.id is None:
            # A standard way for a server to report an error it cannot tie to a request; not an attack signal.
            self._record_event(
                action="downstream/response",
                verdict_allow=False,
                severity="WARN",
                rule_id="airlock.server_null_id_error_dropped",
                reason="Downstream error response with id null dropped (cannot be correlated to a request).",
                artifact_sha256=frame_sha,
                metadata={"error_code": msg.error.code},
            )
            return

        if msg.id is not None and msg.id in self._expired_ids:
            # The answer to a request that already timed out. Never forwarded (the client got a timeout error),
            # but still scanned so a planted canary in it fires AAD.
            del self._expired_ids[msg.id]
            late_verdict = evaluate_tool_response(msg, self._policy)
            if late_verdict.severity == "AAD_FIRE":
                await self._trigger_aad(
                    action="downstream/late_response",
                    rule_id=late_verdict.rule_id,
                    reason=late_verdict.reason,
                    artifact_sha256=late_verdict.artifact_sha256,
                    redactions=late_verdict.redactions,
                )
                return
            self._record_event(
                action="downstream/late_response",
                verdict_allow=False,
                severity="WARN",
                rule_id="airlock.late_response_dropped",
                reason="Downstream answered a request after it timed out; the late response was dropped.",
                artifact_sha256=frame_sha,
                request_id=msg.id,
            )
            return

        if msg.id is None or msg.id not in self._in_flight:
            await self._trigger_aad(
                action="downstream/response",
                rule_id="airlock.unsolicited_response_id",
                reason="Downstream server emitted response for inactive or spoofed JSON-RPC id.",
                artifact_sha256=frame_sha,
                rpc_id=None,
                metadata={"spoofed_id_sha256": hashlib.sha256(str(msg.id).encode("utf-8")).hexdigest()},
            )
            return

        in_flight = self._pop_in_flight(msg.id)
        if in_flight is None:
            return

        resp_verdict = evaluate_tool_response(msg, self._policy, resource_read=in_flight.method == "resources/read")
        # Enforce size/ID/canonicalization safety invariants unconditionally, even in observe mode.
        if resp_verdict.rule_id in _HARD_ENFORCED_RESPONSE_RULES:
            await self._block_hard_response_verdict(in_flight=in_flight, rpc_id=msg.id, verdict=resp_verdict)
            return

        observed_violation = False
        if resp_verdict.severity == "AAD_FIRE":
            if await self._handle_server_violation(
                action=in_flight.method,
                severity="AAD_FIRE",
                rule_id=resp_verdict.rule_id,
                reason=resp_verdict.reason,
                artifact_sha256=resp_verdict.artifact_sha256,
                rpc_id=msg.id,
                tool_name=in_flight.tool_name,
                redactions=resp_verdict.redactions,
                redacted_payload=resp_verdict.redacted_payload,
                already_observed=observed_violation,
            ):
                return
            observed_violation = True

        forward_msg: JsonRpcSuccessResponse | JsonRpcErrorResponse = msg
        verified_names: set[str] | None = None
        issued_cursor: str | None = None

        if in_flight.method == "initialize" and isinstance(msg, JsonRpcSuccessResponse):
            stopped, forward_msg, resp_verdict, observed_violation = await self._process_initialize_response(
                msg=msg, resp_verdict=resp_verdict, observed_violation=observed_violation
            )
            if stopped:
                return

        if in_flight.method == "tools/list" and isinstance(msg, JsonRpcSuccessResponse):
            (
                stopped,
                forward_msg,
                resp_verdict,
                verified_names,
                issued_cursor,
                observed_violation,
            ) = await self._process_tools_list_response(
                msg=msg, resp_verdict=resp_verdict, observed_violation=observed_violation
            )
            if stopped:
                return

        if resp_verdict.rule_id in _HARD_ENFORCED_RESPONSE_RULES:
            await self._block_hard_response_verdict(in_flight=in_flight, rpc_id=msg.id, verdict=resp_verdict)
            return

        if resp_verdict.severity == "AAD_FIRE" or not resp_verdict.verdict_allow:
            final_sev: Literal["BLOCK", "AAD_FIRE"] = "AAD_FIRE" if resp_verdict.severity == "AAD_FIRE" else "BLOCK"
            if await self._handle_server_violation(
                action=in_flight.method,
                severity=final_sev,
                rule_id=resp_verdict.rule_id,
                reason=resp_verdict.reason,
                artifact_sha256=resp_verdict.artifact_sha256,
                rpc_id=msg.id,
                tool_name=in_flight.tool_name,
                redactions=resp_verdict.redactions,
                redacted_payload=resp_verdict.redacted_payload,
                already_observed=observed_violation,
            ):
                return
            observed_violation = True

        wire_resp_body = exact_json_bytes(dump_json_object(forward_msg))
        if len(wire_resp_body) > self._policy.max_payload_bytes:
            oversized_sha = hashlib.sha256(wire_resp_body).hexdigest()
            await self._block_and_reply(
                action=in_flight.method,
                rule_id="airlock.response_too_large",
                reason=f"Response size {len(wire_resp_body)} exceeds limit of {self._policy.max_payload_bytes} bytes.",
                artifact_sha256=oversized_sha,
                rpc_id=msg.id,
                wire_data={"rule_id": "airlock.response_too_large"},
                tool_name=in_flight.tool_name,
            )
            return

        if not observed_violation:
            receipt_sha256 = hashlib.sha256(wire_resp_body).hexdigest()
            self._record_event(
                action=in_flight.method,
                verdict_allow=True,
                severity="INFO",
                rule_id="airlock.response_allowed",
                reason=f"Verified and forwarded downstream response for '{in_flight.method}'.",
                artifact_sha256=receipt_sha256,
                tool_name=in_flight.tool_name,
                request_id=msg.id,
                metadata=self._with_redacted_payload(None, resp_verdict.redacted_payload),
            )
        if verified_names is not None:
            # A fresh listing replaces the verified set (a tool the server stopped listing can no longer be
            # called) and resets prior-cycle cursors; a later page of a paginated listing adds to it.
            base = self._verified_tool_names if (in_flight.paginated and self._verified_tool_names) else set()
            self._verified_tool_names = base | verified_names
            if not in_flight.paginated:
                self._issued_cursors.clear()
        if issued_cursor is not None:
            _remember(self._issued_cursors, issued_cursor, MAX_ISSUED_CURSORS)
        await self._write_client_bytes(wire_resp_body + b"\n")
