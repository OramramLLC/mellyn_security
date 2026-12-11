"""Core Mellyn Security Authorizer orchestrating sessions, taint, capabilities, policy, grants, egress, and audit."""

from __future__ import annotations

import contextlib
import hashlib
import secrets
import threading
import warnings
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from urllib.request import url2pathname

from mellyn.audit import (
    MAX_TAINT_ENTRY_CHARS,
    AuditEvent,
    AuditLogger,
    format_taint_entry,
    hash_untrusted_identifier,
    redact_text,
)
from mellyn.core.arg_rules import evaluate_arg_names, evaluate_regex_rules
from mellyn.core.budgets import BudgetCheckResult
from mellyn.egress import _CONTROL_CHARACTERS, EgressValidator, WorkspacePathGuard
from mellyn.egress.guards import OwnedFile, owned_file_entries
from mellyn.models import RESOURCE_READ_TOOL as RESOURCE_READ_TOOL
from mellyn.models import (
    ApprovalGrant,
    AuthorizationResult,
    Decision,
    RiskTier,
    TaintLevel,
    TaintSource,
    ToolCallRequest,
    canonical_json,
    effective_mcp_method,
    taint_level_rank,
    utc_now,
    validate_json_value,
    validate_scoped_path_globs,
)
from mellyn.policy import (
    UNBOUND_PATH_ARG_NAMES,
    PolicyConfig,
    PolicyEngine,
    ScopedRule,
    ToolCapability,
    is_workspace_write_only_capability,
    tool_key,
    validate_argv,
)
from mellyn.state_store import AuthorizerStateStore, InMemoryStateStore
from mellyn.state_store import SessionLimitError as SessionLimitError

MAX_GRANT_TTL_SECONDS = 86400
MAX_GRANT_USES = 100
DEFAULT_SESSION_TTL_SECONDS = 86400
DEFAULT_MAX_SESSIONS = 10_000
DEFAULT_MAX_TAINT_SAMPLE = 16


@dataclass(frozen=True)
class GrantRequest:
    """One exact tool call to approve inside `Authorizer.issue_grants`."""

    session_id: str
    tool_name: str
    arguments: dict[str, Any]
    mcp_server: str | None = None
    mcp_method: str | None = None
    ttl_seconds: int = 900
    max_uses: int = 1
    arguments_json: str | None = None


def _declared_owned_files(component: object) -> tuple[OwnedFile, ...]:
    """A component's own `owned_files()`; one without the method (an in-memory store) owns none."""
    declare = getattr(component, "owned_files", None)
    return tuple(declare()) if callable(declare) else ()


class Authorizer:
    """
    Deterministic, authorization-first tool-call gatekeeper.

    Decision invariant:
    1. Hard security boundaries (known session, strict RFC 8259 JSON arguments, MCP allowlist,
       capability-bound workspace secret/guardrail jail, argv-only shell execution, SSRF/egress
       allowlist, explicit DENY rules) ALWAYS deny regardless of taint state, approval grants, or
       risk scores.
    2. High-risk tools in a tainted session are NEVER auto-allowed without an explicit taint-safe
       scoped policy rule or a valid human grant for that exact call.
    3. Supporting signals (prompt-injection score, DLP secret hit) can only escalate a decision
       (ALLOW -> REQUIRE_APPROVAL -> DENY), never relax it.

    Session model: session IDs are issued by the authorizer (`create_session`) and unknown IDs are
    denied, so a caller cannot shed taint by inventing a fresh ID. Ephemeral in-memory restarts fail
    closed rather than resetting sessions to clean; configuring `SqliteStateStore` persists session
    taint and exact-call grants durably across restarts while still failing closed on corruption or
    expiry. Taint is recorded automatically whenever an allowed call's result brings outside content
    into the session (by `authorize`, or by `record_tool_result_taint` once the gateway has the server's
    reply); `mark_tainted` is for other sources the harness knows about (an issue body, a PR comment).
    """

    def __init__(
        self,
        *,
        workspace_root: Path,
        policy_config: PolicyConfig | None = None,
        audit_logger: AuditLogger | None = None,
        session_ttl_seconds: int | None = DEFAULT_SESSION_TTL_SECONDS,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        max_taint_sample: int = DEFAULT_MAX_TAINT_SAMPLE,
        state_store: AuthorizerStateStore | None = None,
        owned_files: Sequence[OwnedFile] = (),
        allow_ephemeral_audit: bool = False,
    ) -> None:
        """
        `owned_files` names the entry point's own files (its config and policy), which the agent must not edit.
        The audit logger's and state store's files are added here from their own `owned_files()`.
        """
        # session_ttl_seconds=None: sessions never expire (the stdio gateway's single session lives as long
        # as the process, so an idle client is not locked out after a day).
        if session_ttl_seconds is not None and session_ttl_seconds <= 0:
            raise ValueError("session_ttl_seconds must be positive or None.")
        if max_sessions <= 0:
            raise ValueError("max_sessions must be positive.")
        if max_taint_sample <= 0:
            raise ValueError("max_taint_sample must be positive.")
        self.policy = PolicyEngine(policy_config)
        self.egress = EgressValidator(self.policy.config.allowed_egress_domains)
        if audit_logger is None:
            if not allow_ephemeral_audit:
                warnings.warn(
                    "Authorizer initialized without a durable audit_logger; audit events are kept in memory only "
                    "and will vanish on exit. Pass AuditLogger.open_chained(...) or allow_ephemeral_audit=True "
                    "to acknowledge.",
                    UserWarning,
                    stacklevel=2,
                )
            self.audit = AuditLogger()
        else:
            self.audit = audit_logger
        self.session_ttl_seconds = session_ttl_seconds
        self.max_sessions = max_sessions
        self.max_taint_sample = max_taint_sample
        # FastAPI runs sync handlers in a thread pool; one lock keeps taint and grant use atomic.
        self._lock = threading.Lock()
        self._state: AuthorizerStateStore = state_store if state_store is not None else InMemoryStateStore()
        # The agent must never be able to edit the files that configure or record its own enforcement: an
        # approved write could otherwise rewrite the policy, truncate the ledger, plant a directory at the
        # ledger's lock path (every restart then fails) or reset taint in the state database.
        own = (*owned_files, *_declared_owned_files(self.audit), *_declared_owned_files(self._state))
        self.path_guard = WorkspacePathGuard(
            workspace_root,
            (*self.policy.config.protected_paths, *owned_file_entries(workspace_root, own)),
        )

    @property
    def _grants(self) -> dict[str, ApprovalGrant]:
        return self._state.active_grants_snapshot()

    @property
    def durable_audit(self) -> bool:
        """True when the authorizer's audit logger is backed by a durable file ledger."""
        return self.audit.is_durable

    @property
    def cached_session_count(self) -> int | None:
        """Return cached active session count without acquiring locks or querying SQLite, if available."""
        raw = getattr(self._state, "cached_session_count", None)
        if isinstance(raw, int) and not isinstance(raw, bool):
            return raw
        return None

    def close(self) -> None:
        """Close the backing state store (idempotent)."""
        self._state.close()

    def __enter__(self) -> Authorizer:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # ---- Sessions & taint -------------------------------------------------------------------------

    def create_session(self, *, now: datetime | None = None) -> str:
        """Issue a new, clean session ID. Only IDs issued here are accepted by authorize()."""
        created = now or utc_now()
        session_id = f"ses_{secrets.token_urlsafe(18)}"
        with self._lock:
            self._state.create_session(
                session_id,
                now=created,
                session_ttl_seconds=self.session_ttl_seconds,
                max_sessions=self.max_sessions,
            )
        return session_id

    def ensure_session(self, session_id: str, *, now: datetime | None = None) -> bool:
        """Create or resume an explicit operator-configured session ID. Returns True if newly created."""
        check_time = now or utc_now()
        with self._lock:
            return self._state.ensure_session(
                session_id,
                now=check_time,
                session_ttl_seconds=self.session_ttl_seconds,
                max_sessions=self.max_sessions,
            )

    def reserve_observed_budget(
        self,
        request: ToolCallRequest,
        *,
        now: datetime | None = None,
    ) -> BudgetCheckResult:
        """Record call budget consumption in observe mode when a non-ALLOW call still runs."""
        budget_cfg = self.policy.config.call_budget_config
        if not budget_cfg.is_active:
            return BudgetCheckResult(allowed=True)
        check_time = now or utc_now()
        budget_key = tool_key(request.tool_name, request.mcp_server)
        fallback_name = request.tool_name if request.mcp_server is not None else None
        with self._lock:
            return self._state.reserve_call_budget(
                request.session_id,
                budget=budget_cfg,
                tool_key=budget_key,
                fallback_tool_name=fallback_name,
                now=check_time,
                observe_only=True,
            )

    def has_session(self, session_id: str, *, now: datetime | None = None) -> bool:
        with self._lock:
            return self._state.has_session(
                session_id,
                now=now or utc_now(),
                session_ttl_seconds=self.session_ttl_seconds,
            )

    def _safe_origin_for_request(self, request: ToolCallRequest) -> str:
        if request.mcp_server is None:
            srv_part = "local"
        elif self.policy.is_known_mcp_server(request.mcp_server):
            srv_part = redact_text(request.mcp_server)[:64]
        else:
            srv_part = hash_untrusted_identifier("untrusted_srv", request.mcp_server)

        if self.policy.is_known_tool(request.tool_name, request.mcp_server):
            tool_part = redact_text(request.tool_name)[:64]
        else:
            tool_part = hash_untrusted_identifier("untrusted_tool", request.tool_name)
        return f"{srv_part}:{tool_part}"

    def _sanitize_taint_source(self, source: TaintSource) -> tuple[TaintSource, str]:
        canary_tokens = tuple(getattr(self.audit, "_canary_tokens", ()))
        sanitized = TaintSource(
            source_type=self.audit.scrub_text(source.source_type)[:64],
            origin=self.audit.scrub_text(source.origin)[:MAX_TAINT_ENTRY_CHARS],
            recorded_at=source.recorded_at,
            provenance=source.provenance,
        )
        formatted = self.audit.scrub_text(format_taint_entry(sanitized, canary_tokens=canary_tokens))
        return sanitized, formatted

    def mark_tainted(self, session_id: str, source: TaintSource, *, now: datetime | None = None) -> None:
        """Record that untrusted external content has entered the session and emit a durable audit event."""
        check_time = now or utc_now()
        sanitized, formatted = self._sanitize_taint_source(source)
        with self._lock:
            updated = self._state.record_taint(
                session_id,
                sanitized,
                formatted,
                now=check_time,
                session_ttl_seconds=self.session_ttl_seconds,
                max_taint_sample=self.max_taint_sample,
                missing_ok=False,
            )
        if updated is None:
            raise KeyError(f"Unknown session '{session_id}'.")
        taint_count, taint_entries = updated
        self.audit.record_taint(
            session_id=session_id,
            taint_count=taint_count,
            taint_sources=taint_entries,
            reason=f"Session tainted by '{taint_entries[-1]}'.",
        )

    def _record_tool_taint_locked(
        self, request: ToolCallRequest, check_time: datetime
    ) -> tuple[str, tuple[int, tuple[str, ...]] | None]:
        origin = self._safe_origin_for_request(request)
        provenance = self.policy.taint_provenance_for(request)
        if provenance == TaintLevel.CLEAN:
            provenance = TaintLevel.EXTERNAL
        sanitized, formatted = self._sanitize_taint_source(
            TaintSource(source_type="tool_result", origin=origin, recorded_at=check_time, provenance=provenance)
        )
        updated = self._state.record_taint(
            request.session_id,
            sanitized,
            formatted,
            now=check_time,
            session_ttl_seconds=self.session_ttl_seconds,
            max_taint_sample=self.max_taint_sample,
            missing_ok=True,
        )
        return origin, updated

    def record_tool_result_taint(self, request: ToolCallRequest, *, now: datetime | None = None) -> bool:
        """
        Record taint from an allowed tool call's result AFTER downstream execution succeeds.

        Used by `MCPGateway` (which calls `authorize(..., record_taint_on_allow=False)`) so failed
        or timed-out downstream requests do not taint the session with content that never arrived.
        Emits a durable taint audit event so a session ending immediately still leaves JSONL evidence.
        """
        if not self.policy.brings_untrusted_content(request):
            return False
        check_time = now or utc_now()
        with self._lock:
            origin, updated = self._record_tool_taint_locked(request, check_time)
        if updated is None:
            return False
        taint_count, taint_entries = updated
        self.audit.record_taint(
            session_id=request.session_id,
            taint_count=taint_count,
            taint_sources=taint_entries,
            reason=f"Session tainted by the result of '{origin}'.",
        )
        return True

    def is_tainted(self, session_id: str) -> bool:
        with self._lock:
            state = self._state.get_session_snapshot(session_id)
            return bool(state and state.tainted)

    def get_taint_count(self, session_id: str) -> int:
        with self._lock:
            state = self._state.get_session_snapshot(session_id)
            return state.taint_count if state else 0

    def get_taint_level(self, session_id: str) -> TaintLevel:
        with self._lock:
            state = self._state.get_session_snapshot(session_id)
            return state.taint_level if state else TaintLevel.CLEAN

    def get_taint_sources(self, session_id: str) -> tuple[TaintSource, ...]:
        with self._lock:
            state = self._state.get_session_snapshot(session_id)
            return state.taint_sample if state else ()

    # ---- Human approval grants ------------------------------------------------------------------

    def issue_grant(
        self,
        *,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        approved_by: str,
        mcp_server: str | None = None,
        mcp_method: str | None = None,
        ttl_seconds: int = 900,
        max_uses: int = 1,
        now: datetime | None = None,
        arguments_json: str | None = None,
    ) -> ApprovalGrant:
        """
        Approve one exact tool call (session, operation, tool, MCP server, and full argument set) for a short time.

        Callers must restrict this to human approvers: the API exposes it only to the approver credential,
        never to the agent credential.
        """
        return self.issue_grants(
            (
                GrantRequest(
                    session_id=session_id,
                    tool_name=tool_name,
                    arguments=arguments,
                    mcp_server=mcp_server,
                    mcp_method=mcp_method,
                    ttl_seconds=ttl_seconds,
                    max_uses=max_uses,
                    arguments_json=arguments_json,
                ),
            ),
            approved_by=approved_by,
            now=now,
        )[0]

    def issue_grants(
        self,
        requests: Sequence[GrantRequest],
        *,
        approved_by: str,
        now: datetime | None = None,
    ) -> list[ApprovalGrant]:
        """
        Issue one exact-call grant per request, all or none.

        Every bound is checked before anything is stored, and the state store writes the grants in one step: if
        any request names an unknown or expired session, it raises `KeyError` and no grant from the batch exists.
        """
        for req in requests:
            if not 0 < req.ttl_seconds <= MAX_GRANT_TTL_SECONDS:
                raise ValueError(f"ttl_seconds must be between 1 and {MAX_GRANT_TTL_SECONDS} seconds.")
            if not 0 < req.max_uses <= MAX_GRANT_USES:
                raise ValueError(f"max_uses must be between 1 and {MAX_GRANT_USES}.")
        issued_at = now or utc_now()
        grants = [
            ApprovalGrant(
                grant_id=f"grt_{secrets.token_hex(10)}",
                session_id=req.session_id,
                tool_name=req.tool_name,
                mcp_server=req.mcp_server,
                arguments_json=req.arguments_json if req.arguments_json is not None else canonical_json(req.arguments),
                approved_by=approved_by,
                expires_at=issued_at + timedelta(seconds=req.ttl_seconds),
                max_uses=req.max_uses,
                mcp_method=req.mcp_method,
            )
            for req in requests
        ]
        with self._lock:
            self._state.issue_grants(
                grants,
                now=issued_at,
                session_ttl_seconds=self.session_ttl_seconds,
            )
        return grants

    def issue_scoped_lease(
        self,
        *,
        session_id: str,
        tool_name: str,
        path_globs: Sequence[str],
        approved_by: str,
        mcp_server: str | None = None,
        mcp_method: str | None = None,
        ttl_seconds: int = 600,
        max_uses: int = 10,
        max_taint_level: TaintLevel = TaintLevel.WORKSPACE,
        now: datetime | None = None,
    ) -> ApprovalGrant:
        """
        Issue a bounded human-approved capability lease for workspace-path-guarded tools.

        Refuses shell tools, external URL/egress tools, and unbound tools (fail closed).
        """
        if not 0 < ttl_seconds <= MAX_GRANT_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be between 1 and {MAX_GRANT_TTL_SECONDS} seconds.")
        if not 0 < max_uses <= MAX_GRANT_USES:
            raise ValueError(f"max_uses must be between 1 and {MAX_GRANT_USES}.")
        clean_globs = validate_scoped_path_globs(path_globs)
        cap = self.policy.capability_for(tool_name, mcp_server)
        has_paths = cap is not None and bool(
            cap.path_write_args or cap.path_read_args or cap.optional_path_read_args or cap.path_read_list_args
        )
        if (
            cap is None
            or cap.pure
            or not has_paths
            or bool(cap.url_args)
            or bool(cap.url_read_args)
            or cap.shell_argv_arg is not None
        ):
            raise ValueError(
                f"Scoped capability leases are only permitted on workspace-path-bounded tools, not '{tool_name}'."
            )
        issued_at = now or utc_now()
        grant = ApprovalGrant(
            grant_id=f"grt_{secrets.token_hex(10)}",
            session_id=session_id,
            tool_name=tool_name,
            mcp_server=mcp_server,
            arguments_json="{}",
            approved_by=approved_by,
            expires_at=issued_at + timedelta(seconds=ttl_seconds),
            max_uses=max_uses,
            mcp_method=mcp_method,
            scope_path_globs=clean_globs,
            max_taint_level=max_taint_level,
        )
        with self._lock:
            snap = self._state.get_session_snapshot(session_id)
            if snap is None or not self._state.has_session(
                session_id,
                now=issued_at,
                session_ttl_seconds=self.session_ttl_seconds,
            ):
                raise KeyError(f"Unknown or expired session '{session_id}'.")
            risk_tier = self.policy.classify_risk(tool_name, mcp_server)
            audit_reason = (
                f"Human approver '{approved_by}' issued scoped lease {grant.grant_id} "
                f"for {list(clean_globs)} (max_taint={max_taint_level.value}, "
                f"max_uses={max_uses}, expires={grant.expires_at.isoformat()})."
            )
            # Audit BEFORE persisting to state so AuditChainError fails closed with zero unaudited lease.
            self.record_approval_decision(
                session_id=session_id,
                tool_name=tool_name,
                mcp_server=mcp_server,
                arguments={
                    "scope_path_globs": list(clean_globs),
                    "max_taint_level": max_taint_level.value,
                    "max_uses": max_uses,
                    "expires_at": grant.expires_at.isoformat(),
                },
                decision="lease_granted",
                risk_tier=risk_tier.value,
                tainted=snap.tainted,
                taint_sources=snap.taint_entries,
                reasons=(audit_reason,),
                grant_id=grant.grant_id,
                policy_id="approvals.lease",
            )
            self._state.issue_grants(
                (grant,),
                now=issued_at,
                session_ttl_seconds=self.session_ttl_seconds,
            )
        return grant

    def resolve_lease_paths(self, request: ToolCallRequest) -> tuple[str, ...] | None:
        """Return validated workspace-relative paths for a path-bounded tool request, if lease-eligible."""
        cap = self.policy.capability_for(request.tool_name, request.mcp_server)
        return self._resolved_paths_for_capability(cap, request.arguments)

    def record_approval_decision(
        self,
        *,
        session_id: str,
        tool_name: str,
        mcp_server: str | None,
        arguments: dict[str, Any],
        decision: str,
        risk_tier: str,
        tainted: bool,
        taint_sources: tuple[str, ...],
        reasons: tuple[str, ...],
        grant_id: str | None = None,
        policy_id: str = "approvals.human",
    ) -> AuditEvent:
        """Record a redacted, hash-chained human approval or rejection decision in the audit ledger."""
        return self.audit.record_approval_decision(
            session_id=session_id,
            tool_name=tool_name,
            mcp_server=mcp_server,
            arguments=arguments,
            decision=decision,
            risk_tier=risk_tier,
            tainted=tainted,
            taint_sources=taint_sources,
            reasons=reasons,
            grant_id=grant_id,
            policy_id=policy_id,
        )

    # ---- Authorization ---------------------------------------------------------------------------

    def authorize(
        self,
        request: ToolCallRequest,
        *,
        now: datetime | None = None,
        record_taint_on_allow: bool = True,
        denial_reason: str | None = None,
        arguments_json: str | None = None,
        args_sha256: str | None = None,
        observe_budgets: bool = False,
    ) -> AuthorizationResult:
        """Evaluate a tool call and record a redacted audit event."""
        with self._lock:
            return self._authorize_locked(
                request,
                now or utc_now(),
                record_taint_on_allow=record_taint_on_allow,
                denial_reason=denial_reason,
                arguments_json=arguments_json,
                args_sha256=args_sha256,
                observe_budgets=observe_budgets,
            )

    def _check_url_arg(
        self,
        raw_url: object,
        *,
        allow_unlisted_approval: bool = False,
    ) -> tuple[str | None, str | None, str | None]:
        """Return `(hard_deny_reason, approval_reason, allow_reason)` for a tool URL argument."""
        if not isinstance(raw_url, str):
            return "URL is empty or not a string.", None, None
        status, reason = self.egress.classify_url(raw_url)
        if status == "allow":
            return None, None, reason
        if (
            status == "unlisted_domain"
            and allow_unlisted_approval
            and self.policy.config.egress_unknown_domain_require_approval
        ):
            return None, f"{reason} Human approval required.", None
        return reason, None, None

    def _check_hard_boundaries(
        self,
        request: ToolCallRequest,
        risk_tier: RiskTier,
        reasons: list[str],
        *,
        denial_reason: str | None,
        approval_reasons: list[str] | None = None,
    ) -> tuple[str | None, str]:
        """Enforce non-negotiable request boundaries (steps 0b–3). Returns `(deny_reason, argv_key)`."""
        # 0b. Hard boundary: arguments must be a valid RFC 8259 JSON mapping
        if not isinstance(request.arguments, dict):
            return "Tool arguments must be a dictionary.", "argv"
        try:
            validate_json_value(request.arguments)
        except (TypeError, ValueError) as exc:
            return f"Invalid tool arguments: {exc}", "argv"

        # 1. Hard boundary: MCP server allowlist
        if request.mcp_server is not None and "/" in request.mcp_server:
            return "Invalid MCP server identifier.", "argv"
        mcp_ok, mcp_reason = self.policy.check_mcp_server(request.mcp_server)
        if not mcp_ok:
            return mcp_reason, "argv"

        # 1b. Hard boundary: MCP operation identity separation (tools/call vs resources/read)
        op_method = effective_mcp_method(request.tool_name, request.mcp_method)
        if op_method == "tools/call" and (request.tool_name == RESOURCE_READ_TOOL or "/" in request.tool_name):
            return "Reserved MCP operation name cannot be invoked via tools/call.", "argv"
        if op_method == "resources/read" and request.tool_name != RESOURCE_READ_TOOL:
            return "resources/read requests must use the reserved resource-read operation identity.", "argv"

        # 1c. Hard boundary: caller-detected protocol/pinning denial (e.g. failed pinned_tool_hashes check)
        if denial_reason is not None:
            return denial_reason, "argv"

        # 2. Hard boundary: MCP resource reads of file:// URIs
        if op_method == "resources/read":
            uri_ok, uri_reason = self._check_resource_uri(request.arguments.get("uri"))
            if not uri_ok:
                return uri_reason, "argv"
            reasons.append(uri_reason)

        # 3. Hard boundary: Capability-bound path, shell, and URL guards
        capability = self.policy.capability_for(request.tool_name, request.mcp_server)
        argv_key = (
            capability.shell_argv_arg if capability is not None and capability.shell_argv_arg is not None else "argv"
        )
        if capability is not None:
            names_result = evaluate_arg_names(
                request.arguments,
                capability.compiled_arg_rules,
                implicit_allowed=capability.bound_arg_names,
            )
            if not names_result.allowed:
                return names_result.reason, argv_key
            cap_ok, cap_reasons = self._enforce_capability(
                capability,
                request.arguments,
                approval_reasons=approval_reasons,
            )
            if not cap_ok:
                return cap_reasons[0], argv_key
            reasons.extend(cap_reasons)
            regex_result = evaluate_regex_rules(request.arguments, capability.compiled_arg_rules)
            if not regex_result.allowed:
                return regex_result.reason, argv_key
            if not capability.pure and not capability.has_io_guards:
                path_ok, path_reasons = self._guard_unbound_paths(request.arguments)
                if not path_ok:
                    return path_reasons[0], argv_key
                reasons.extend(path_reasons)
            elif request.mcp_server is not None and not self.policy.has_explicit_capability(
                request.tool_name, request.mcp_server
            ):
                bound_args: frozenset[str] = (
                    frozenset()
                    if risk_tier == RiskTier.HIGH
                    else frozenset(
                        name.lower()
                        for name in (
                            *capability.path_read_args,
                            *capability.optional_path_read_args,
                            *capability.path_read_list_args,
                            *capability.path_write_args,
                        )
                    )
                )
                path_ok, path_reasons = self._guard_unbound_paths(request.arguments, skip_args=bound_args)
                if not path_ok:
                    return path_reasons[0], argv_key
                reasons.extend(path_reasons)
        else:
            # No binding: guess path arguments by name and hold them to the write rules (see UNBOUND_PATH_ARG_NAMES).
            path_ok, path_reasons = self._guard_unbound_paths(request.arguments)
            if not path_ok:
                return path_reasons[0], argv_key
            reasons.extend(path_reasons)

        # Defense in depth: an unbound "url" argument checks the strict egress allowlist (never unlisted-domain HITL)
        # on EVERY tool, whatever its capability says, unless url_args or url_read_args already checked it.
        if "url" in request.arguments and (
            capability is None or ("url" not in capability.url_args and "url" not in capability.url_read_args)
        ):
            hard_deny, need_approval, allow_reason = self._check_url_arg(
                request.arguments.get("url", ""),
                allow_unlisted_approval=False,
            )
            if hard_deny is not None:
                return hard_deny, argv_key
            if need_approval is not None:
                return need_approval, argv_key
            if allow_reason is not None:
                reasons.append(allow_reason)

        return None, argv_key

    def _authorize_locked(
        self,
        request: ToolCallRequest,
        check_time: datetime,
        *,
        record_taint_on_allow: bool,
        denial_reason: str | None = None,
        arguments_json: str | None = None,
        args_sha256: str | None = None,
        observe_budgets: bool = False,
    ) -> AuthorizationResult:
        eff_args_sha256 = (
            args_sha256
            if args_sha256 is not None
            else (hashlib.sha256(arguments_json.encode("utf-8")).hexdigest() if arguments_json is not None else None)
        )
        risk_tier = self.policy.classify_risk(request.tool_name, request.mcp_server)
        state = self._state.touch_session(
            request.session_id,
            now=check_time,
            session_ttl_seconds=self.session_ttl_seconds,
        )

        # 0. Hard boundary: the session must have been issued by this authorizer
        if state is None:
            reason = "Unknown session ID; sessions must be created by the authorizer (fails closed after restart)."
            return self._finalize(
                request,
                Decision.DENY,
                risk_tier,
                False,
                (),
                [reason],
                taint_count=0,
                session_known=False,
                args_sha256=eff_args_sha256,
            )

        tainted = state.tainted
        taint_level = state.taint_level
        taint_entries = state.taint_entries
        taint_count = state.taint_count
        reasons: list[str] = []
        boundary_approval_reasons: list[str] = []
        policy_id: str | None = None
        grant_id: str | None = None
        capability = self.policy.capability_for(request.tool_name, request.mcp_server)

        boundary_deny, argv_key = self._check_hard_boundaries(
            request,
            risk_tier,
            reasons,
            denial_reason=denial_reason,
            approval_reasons=boundary_approval_reasons,
        )
        if boundary_deny is not None:
            return self._finalize(
                request,
                Decision.DENY,
                risk_tier,
                tainted,
                taint_entries,
                [*reasons, boundary_deny],
                taint_count=taint_count,
                taint_level=taint_level,
                args_sha256=eff_args_sha256,
            )

        # 4. Evaluate scoped policy rules (explicit DENY always wins)
        matched_rule = self.policy.match_scoped_rule(request, argv_key=argv_key)
        if matched_rule and matched_rule.effect == Decision.DENY:
            reasons.append(f"Denied by scoped policy '{matched_rule.rule_id}': {matched_rule.description}")
            return self._finalize(
                request,
                Decision.DENY,
                risk_tier,
                tainted,
                taint_entries,
                reasons,
                policy_id=matched_rule.rule_id,
                taint_count=taint_count,
                taint_level=taint_level,
                args_sha256=eff_args_sha256,
            )

        # 5. Base decision from risk tier + taint state + scoped allow
        allow_non_exec_doc = self._allows_workspace_doc_write(
            risk_tier=risk_tier,
            taint_level=taint_level,
            capability=capability,
            arguments=request.arguments,
        )
        decision = self._evaluate_base_decision(
            risk_tier,
            tainted,
            matched_rule,
            reasons,
            taint_level=taint_level,
            allow_workspace_doc_write=allow_non_exec_doc,
        )
        if matched_rule and decision == Decision.ALLOW:
            policy_id = matched_rule.rule_id
        if boundary_approval_reasons:
            reasons.extend(boundary_approval_reasons)
            if decision == Decision.ALLOW:
                decision = Decision.REQUIRE_APPROVAL
                policy_id = None

        # 6. A human exact grant or bounded scoped lease can turn REQUIRE_APPROVAL into ALLOW
        matching_grants: list[ApprovalGrant] = []
        if decision == Decision.REQUIRE_APPROVAL:
            usable_grants = self._state.list_usable_grants(request.session_id, now=check_time)
            if usable_grants:
                req_args_json = arguments_json
                if req_args_json is None:
                    try:
                        req_args_json = canonical_json(request.arguments)
                    except (TypeError, ValueError):
                        req_args_json = None
                    if req_args_json is not None and eff_args_sha256 is None:
                        eff_args_sha256 = hashlib.sha256(req_args_json.encode("utf-8")).hexdigest()
                resolved_rel_paths: tuple[str, ...] | None = None
                if any(grant.is_scoped_lease for grant in usable_grants):
                    resolved_rel_paths = self._resolved_paths_for_capability(capability, request.arguments)
                for grant in usable_grants:
                    if grant.is_scoped_lease:
                        if resolved_rel_paths is not None and grant.matches_scoped_lease(
                            request,
                            resolved_rel_paths=resolved_rel_paths,
                            session_taint_level=taint_level,
                            now=check_time,
                        ):
                            matching_grants.append(grant)
                    elif req_args_json is not None and grant.matches(
                        request, now=check_time, request_arguments_json=req_args_json
                    ):
                        matching_grants.append(grant)
                if matching_grants:
                    decision = Decision.ALLOW

        # 7. Apply supporting risk signals (escalate ONLY; never downgrade)
        decision = self._apply_risk_signals(request, decision, reasons)

        consumed_grant: ApprovalGrant | None = None
        if decision == Decision.ALLOW and matching_grants:
            # A grant is spent only after risk signals leave ALLOW, and atomically so concurrent callers fail closed.
            for candidate in matching_grants:
                if self._state.consume_grant(candidate.grant_id, now=check_time):
                    consumed_grant = candidate
                    grant_id = candidate.grant_id
                    reasons.append(
                        f"Approved by human grant '{candidate.grant_id}' (approved_by={candidate.approved_by})."
                    )
                    break
            if consumed_grant is None:
                decision = Decision.REQUIRE_APPROVAL
                grant_id = None
                reasons.append("Approval grant was already consumed or expired; requiring approval.")

        try:
            budget_exceeded_reason: str | None = None
            budget_rule_id: str | None = None
            budget_cfg = self.policy.config.call_budget_config
            if decision == Decision.ALLOW and budget_cfg.is_active:
                budget_key = tool_key(request.tool_name, request.mcp_server)
                fallback_name = request.tool_name if request.mcp_server is not None else None
                budget_res = self._state.reserve_call_budget(
                    request.session_id,
                    budget=budget_cfg,
                    tool_key=budget_key,
                    fallback_tool_name=fallback_name,
                    now=check_time,
                    observe_only=observe_budgets,
                )
                if not budget_res.allowed:
                    if observe_budgets:
                        budget_exceeded_reason = budget_res.reason
                        budget_rule_id = budget_res.rule_id
                        reasons.append(f"Observe mode: {budget_res.reason}")
                    else:
                        if consumed_grant is not None:
                            with contextlib.suppress(Exception):
                                self._state.restore_grant(consumed_grant, now=check_time)
                            consumed_grant = None
                            grant_id = None
                        decision = Decision.DENY
                        policy_id = budget_res.rule_id
                        reasons.append(budget_res.reason)

            if decision == Decision.ALLOW:
                # The result of this call will enter the agent's context: taint the session (the gateway defers
                # this to record_tool_result_taint, once it knows whether the server actually replied).
                if record_taint_on_allow and self.policy.brings_untrusted_content(request):
                    origin, updated = self._record_tool_taint_locked(request, check_time)
                    if updated is not None:
                        taint_count, taint_entries = updated
                    reasons.append(f"Session tainted by the result of '{origin}'.")
            elif grant_id is not None:
                grant_id = None

            return self._finalize(
                request,
                decision,
                risk_tier,
                tainted,
                taint_entries,
                reasons,
                policy_id=policy_id,
                grant_id=grant_id,
                taint_count=taint_count,
                taint_level=taint_level,
                args_sha256=eff_args_sha256,
                budget_exceeded_reason=budget_exceeded_reason,
                budget_rule_id=budget_rule_id,
            )
        except BaseException:
            # The caller gets an error, not ALLOW, so the call never runs: give the spent use back rather than
            # leave a consumed grant with no audit record of the decision it paid for. A refund that fails too
            # loses the use, which is the fail-closed outcome; the original error is the one raised.
            if consumed_grant is not None:
                with contextlib.suppress(Exception):
                    self._state.restore_grant(consumed_grant, now=check_time)
            raise

    def _enforce_capability(
        self,
        capability: ToolCapability,
        arguments: dict[str, Any],
        *,
        approval_reasons: list[str] | None = None,
    ) -> tuple[bool, list[str]]:
        """Run every hard-boundary guard declared by `capability`. Fails closed on missing or invalid args."""
        notes: list[str] = []

        for arg_name in capability.path_read_args:
            ok, reason = self.path_guard.validate_path(arguments.get(arg_name, ""), is_write=False)
            if not ok:
                return False, [reason]
            notes.append(reason)

        for arg_name in capability.optional_path_read_args:
            raw_val = arguments.get(arg_name)
            target = "." if raw_val is None else raw_val
            ok, reason = self.path_guard.validate_path(target, is_write=False)
            if not ok:
                return False, [reason]
            notes.append(reason)

        for arg_name in capability.path_read_list_args:
            paths = arguments.get(arg_name)
            if not isinstance(paths, list | tuple) or not paths:
                return False, [f"Argument '{arg_name}' must be a non-empty list of paths."]
            for item in paths:
                ok, reason = self.path_guard.validate_path(item, is_write=False)
                if not ok:
                    return False, [reason]
                notes.append(reason)

        for arg_name in capability.path_write_args:
            ok, reason = self.path_guard.validate_path(arguments.get(arg_name, ""), is_write=True)
            if not ok:
                return False, [reason]
            notes.append(reason)

        if capability.shell_argv_arg is not None:
            ok, reason = validate_argv(arguments, argv_key=capability.shell_argv_arg)
            if not ok:
                return False, [reason]
            notes.append(reason)

        for arg_group, allow_unlisted_approval in (
            (capability.url_read_args, True),
            (capability.url_args, False),
        ):
            for arg_name in arg_group:
                hard_deny, need_approval, allow_reason = self._check_url_arg(
                    arguments.get(arg_name, ""),
                    allow_unlisted_approval=allow_unlisted_approval,
                )
                if hard_deny is not None:
                    return False, [hard_deny]
                if need_approval is not None:
                    if approval_reasons is not None:
                        approval_reasons.append(need_approval)
                    else:
                        return False, [need_approval]
                elif allow_reason is not None:
                    notes.append(allow_reason)

        return True, notes

    def _guard_unbound_paths(
        self, arguments: dict[str, Any], *, skip_args: frozenset[str] = frozenset()
    ) -> tuple[bool, list[str]]:
        """Path-like arguments of a tool with no capability binding, checked as writes (strictest)."""
        notes: list[str] = []
        for name, value in arguments.items():
            canonical_arg = name.lower()
            if canonical_arg in skip_args or canonical_arg not in UNBOUND_PATH_ARG_NAMES:
                continue
            values = value if isinstance(value, list | tuple) else [value]
            for item in values:
                if not isinstance(item, str):
                    continue  # not a path string; a bound capability would reject it, a guess should not
                ok, reason = self.path_guard.validate_path(item, is_write=True)
                if not ok:
                    return False, [f"Unbound tool argument '{canonical_arg}': {reason}"]
                notes.append(f"Unbound tool argument '{canonical_arg}': {reason}")
        return True, notes

    def _check_resource_uri(self, uri: object) -> tuple[bool, str]:
        if not isinstance(uri, str) or not uri.strip():
            return False, "resources/read requires a non-empty string 'uri'."
        if _CONTROL_CHARACTERS.search(uri):
            return False, "Resource URI contains control characters."
        try:
            parsed = urlparse(uri.strip())
            port = parsed.port
        except ValueError:
            return False, "Malformed resource URI authority or port."
        if not parsed.scheme:
            return False, "Resource URI is missing a scheme."
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            return False, "Resource URIs with embedded credentials/userinfo are forbidden."
        hostport = parsed.netloc
        if "]" in hostport:
            _, _, after_bracket = hostport.rpartition("]")
            has_colon_port = ":" in after_bracket
        else:
            has_colon_port = ":" in hostport
        if has_colon_port and (port is None or port <= 0):
            return False, "Resource URI specifies an empty or invalid port."
        scheme = parsed.scheme.lower()
        if scheme in ("http", "https"):
            return self.egress.validate_url(uri.strip())
        if scheme != "file":
            return True, "Non-file resource URI scheme; risk tier decides."
        if parsed.query or parsed.fragment or "?" in uri or "#" in uri:
            return False, "file:// resource URI must not contain query or fragment components."
        if port is not None or parsed.netloc.lower() not in ("", "localhost"):
            return False, "file:// URI on remote host or with port is denied."
        try:
            local_path = url2pathname(parsed.path)
        except (OSError, ValueError):
            return False, "Malformed file:// resource URI path."
        return self.path_guard.validate_path(local_path, is_write=False)

    def _allows_workspace_doc_write(
        self,
        *,
        risk_tier: RiskTier,
        taint_level: TaintLevel,
        capability: ToolCapability | None,
        arguments: dict[str, Any],
    ) -> bool:
        if (
            risk_tier != RiskTier.MEDIUM
            or taint_level != TaintLevel.WORKSPACE
            or not self.policy.config.allow_workspace_tainted_doc_writes
            or not is_workspace_write_only_capability(capability)
            or capability is None
        ):
            return False
        return all(
            self.path_guard.is_non_executable_write_target(arguments.get(arg_name, ""))
            for arg_name in capability.path_write_args
        )

    def _resolved_paths_for_capability(
        self, capability: ToolCapability | None, arguments: dict[str, Any]
    ) -> tuple[str, ...] | None:
        if (
            capability is None
            or capability.pure
            or capability.url_args
            or capability.url_read_args
            or capability.shell_argv_arg is not None
        ):
            return None
        resolved: list[str] = []
        for arg_name in capability.path_read_args:
            rel = self.path_guard.resolve_relative_posix(arguments.get(arg_name, ""), is_write=False)
            if rel is None:
                return None
            resolved.append(rel)
        for arg_name in capability.optional_path_read_args:
            raw_val = arguments.get(arg_name)
            target = "." if raw_val is None else raw_val
            rel = self.path_guard.resolve_relative_posix(target, is_write=False)
            if rel is None:
                return None
            resolved.append(rel)
        for arg_name in capability.path_read_list_args:
            paths = arguments.get(arg_name)
            if not isinstance(paths, list | tuple) or not paths:
                return None
            for item in paths:
                rel = self.path_guard.resolve_relative_posix(item, is_write=False)
                if rel is None:
                    return None
                resolved.append(rel)
        for arg_name in capability.path_write_args:
            rel = self.path_guard.resolve_relative_posix(arguments.get(arg_name, ""), is_write=True)
            if rel is None:
                return None
            resolved.append(rel)
        return tuple(resolved) if resolved else None

    @staticmethod
    def _evaluate_base_decision(
        risk_tier: RiskTier,
        tainted: bool,
        matched_rule: ScopedRule | None,
        reasons: list[str],
        *,
        taint_level: TaintLevel | None = None,
        allow_workspace_doc_write: bool = False,
    ) -> Decision:
        eff_level = taint_level if taint_level is not None else (TaintLevel.EXTERNAL if tainted else TaintLevel.CLEAN)
        if matched_rule and matched_rule.effect == Decision.ALLOW:
            rule_permits_level = (
                not tainted
                or matched_rule.allow_when_tainted
                or (
                    matched_rule.max_taint_level is not None
                    and taint_level_rank(eff_level) <= taint_level_rank(matched_rule.max_taint_level)
                )
            )
            if rule_permits_level:
                reasons.append(f"Allowed by scoped policy '{matched_rule.rule_id}'.")
                return Decision.ALLOW
            reasons.append(
                f"Scoped policy '{matched_rule.rule_id}' does not permit execution in a tainted session; "
                "requiring approval."
            )
            return Decision.REQUIRE_APPROVAL

        if matched_rule and matched_rule.effect == Decision.REQUIRE_APPROVAL:
            reasons.append(f"Approval required by scoped policy '{matched_rule.rule_id}'.")
            return Decision.REQUIRE_APPROVAL

        if risk_tier == RiskTier.LOW:
            reasons.append("Low-risk tool call permitted.")
            return Decision.ALLOW

        if risk_tier == RiskTier.MEDIUM:
            if tainted:
                if allow_workspace_doc_write:
                    reasons.append("Medium-risk non-executable local workspace write permitted under workspace taint.")
                    return Decision.ALLOW
                reasons.append("Medium-risk tool call in a tainted session requires human approval.")
                return Decision.REQUIRE_APPROVAL
            reasons.append("Medium-risk tool call in a clean session permitted.")
            return Decision.ALLOW

        # HIGH risk (including unknown tools)
        if tainted:
            reasons.append("High-risk tool call in a tainted session requires explicit policy allow or human approval.")
            return Decision.REQUIRE_APPROVAL

        reasons.append("High-risk tool call requires explicit policy allow or human approval.")
        return Decision.REQUIRE_APPROVAL

    def _apply_risk_signals(self, request: ToolCallRequest, current: Decision, reasons: list[str]) -> Decision:
        """Signals can escalate ALLOW -> REQUIRE_APPROVAL -> DENY, never relax."""
        signals = request.signals
        config = self.policy.config
        decision = current

        if signals.dlp_secret_detected:
            if config.deny_on_dlp_secret:
                reasons.append("DLP signal: potential secret detected in tool payload; escalating to DENY.")
                decision = Decision.DENY
            elif decision == Decision.ALLOW:
                reasons.append("DLP signal: potential secret detected; escalating to REQUIRE_APPROVAL.")
                decision = Decision.REQUIRE_APPROVAL

        score = signals.injection_score
        if score >= config.injection_deny_threshold:
            reasons.append(
                f"Injection signal ({score:.2f} >= {config.injection_deny_threshold:.2f}); escalating to DENY."
            )
            decision = Decision.DENY
        elif score >= config.injection_escalate_threshold and decision == Decision.ALLOW:
            reasons.append(
                f"Injection signal ({score:.2f} >= {config.injection_escalate_threshold:.2f}); "
                "escalating to REQUIRE_APPROVAL."
            )
            decision = Decision.REQUIRE_APPROVAL

        return decision

    def _finalize(
        self,
        request: ToolCallRequest,
        decision: Decision,
        risk_tier: RiskTier,
        tainted: bool,
        taint_sources: tuple[TaintSource | str, ...],
        reasons: list[str],
        *,
        policy_id: str | None = None,
        grant_id: str | None = None,
        taint_count: int = 0,
        taint_level: TaintLevel = TaintLevel.CLEAN,
        session_known: bool = True,
        args_sha256: str | None = None,
        budget_exceeded_reason: str | None = None,
        budget_rule_id: str | None = None,
    ) -> AuthorizationResult:
        server_known = self.policy.is_known_mcp_server(request.mcp_server)
        tool_known = server_known and self.policy.is_known_tool(request.tool_name, request.mcp_server)
        event = self.audit.record(
            session_id=request.session_id,
            tool_name=request.tool_name,
            mcp_server=request.mcp_server,
            arguments=request.arguments,
            decision=decision,
            risk_tier=risk_tier,
            tainted=tainted,
            taint_sources=taint_sources,
            reasons=tuple(reasons),
            policy_id=policy_id,
            grant_id=grant_id,
            taint_count=taint_count,
            session_known=session_known,
            tool_known=tool_known,
            server_known=server_known,
            args_sha256=args_sha256,
        )
        return AuthorizationResult(
            decision=decision,
            risk_tier=risk_tier,
            tainted=tainted,
            reasons=tuple(reasons),
            audit_id=event.audit_id,
            policy_id=policy_id,
            grant_id=grant_id,
            taint_level=taint_level,
            budget_exceeded_reason=budget_exceeded_reason,
            budget_rule_id=budget_rule_id,
        )
