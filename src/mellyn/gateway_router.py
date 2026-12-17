"""
Multi-server MCP JSON-RPC 2.0 router, AgBOM pin verifier, taint propagator, scanner gate, and AAD handler.

Builds on `mellyn.gateway_protocol` without importing `mellyn.mcp_gateway`.
"""

from __future__ import annotations

import hmac
import sys
from collections import OrderedDict
from collections.abc import Callable, Mapping
from typing import Any, Literal

from mellyn.approvals import PendingApprovals
from mellyn.authorizer import Authorizer
from mellyn.core.agbom import (
    UnpinnedToolPolicy,
    compute_instructions_pin,
    evaluate_tools_list_pins,
    flag_poisoned_catalog_tools,
)
from mellyn.core.budgets import validate_operator_session_id
from mellyn.core.normalize import (
    JsonObject,
    JsonValue,
    as_json_object,
    has_disallowed_invisible_unicode,
    has_invisible_unicode,
    sha256_exact,
)
from mellyn.gateway_protocol import (
    _DOWNSTREAM_METHODS,
    FORWARDED_SERVER_NOTIFICATIONS,
    GATEWAY_INFO,
    INIT_TIMEOUT_SECONDS,
    JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    MAX_ARGUMENTS_BYTES,
    MAX_LIST_PAGES,
    MELLYN_AAD_CONTAINED,
    MELLYN_APPROVAL_REQUIRED,
    MELLYN_POLICY_DENIED,
    TOOL_SEPARATOR,
    Downstream,
    _came_from_server,
    _jsonrpc_error,
    _jsonrpc_result,
    _relay,
    _valid_jsonrpc_response,
    _valid_name,
    _valid_request_id,
    compute_tools_hash,
    fetch_tools_strict,
    initialize_downstream,
)
from mellyn.models import (
    DOWNSTREAM_ERROR,
    RESOURCE_READ_TOOL,
    SUPPORTED_PROTOCOL_VERSIONS,
    Decision,
    TaintSource,
    ToolCallRequest,
    canonical_json,
)
from mellyn.scanner import ScannerConfig, ScanResult, invisible_unicode_tools, scan_value

_MAX_CLEAN_LISTING_CACHE = 64


class MCPGateway:
    """Deterministic MCP JSON-RPC 2.0 policy enforcement gateway over one or more downstream servers."""

    def __init__(
        self,
        *,
        authorizer: Authorizer,
        servers: Mapping[str, Downstream],
        approvals: PendingApprovals | None = None,
        notify_client: Callable[[dict[str, Any]], None] | None = None,
        session_id: str | None = None,
        scanner_config: ScannerConfig | None = None,
        mode: Literal["enforce", "observe"] = "enforce",
        allow_observe_mode: bool = False,
        max_payload_bytes: int = MAX_ARGUMENTS_BYTES,
    ) -> None:
        if not servers:
            raise ValueError("The gateway needs at least one downstream server.")
        for name in servers:
            if TOOL_SEPARATOR in name or not name:
                raise ValueError(f"Server name '{name}' must not be empty or contain '{TOOL_SEPARATOR}'.")
        if mode not in ("enforce", "observe"):
            raise ValueError(f"Unsupported gateway mode {mode!r}; expected 'enforce' or 'observe'.")
        if mode == "observe" and not allow_observe_mode:
            raise ValueError("Observe mode requires explicit allow_observe_mode = true (fail closed).")
        if isinstance(max_payload_bytes, bool) or not isinstance(max_payload_bytes, int) or max_payload_bytes < 1:
            raise ValueError("max_payload_bytes must be a positive integer.")
        self.authorizer = authorizer
        self.servers = dict(servers)
        self.approvals = approvals
        self.notify_client = notify_client or (lambda _msg: None)
        if session_id is not None:
            clean_sid = validate_operator_session_id(session_id)
            authorizer.ensure_session(clean_sid)
            self.session_id = clean_sid
        else:
            self.session_id = authorizer.create_session()
        self.scanner_config = scanner_config
        self.mode: Literal["enforce", "observe"] = mode
        self.allow_observe_mode = allow_observe_mode
        self.max_payload_bytes = max_payload_bytes
        self._quarantined_servers: set[str] = set()
        self._aad_tripped = False
        self._resource_owner: dict[str, str | None] = {}  # uri -> server (None when two servers claim it)
        # (server, listing digest) -> names withheld by the poisoning heuristics (empty when the listing is clean).
        self._tool_listing_flags: OrderedDict[tuple[str, str], frozenset[str]] = OrderedDict()
        self._withheld_tools: dict[str, frozenset[str]] = {}

    # ---- AAD & Scanner helpers -------------------------------------------------------------------

    def _trigger_aad(self, server_name: str) -> None:
        """
        Sever the whole session, not just `server_name`, as the Airlock does.

        A canary in a request means the agent already holds it (response scanning missed it once), so every other
        server is the obvious next way out. All servers are stopped and every later call is refused.
        """
        del server_name  # the trigger is recorded in the audit log; containment covers every server
        self._aad_tripped = True
        self._quarantined_servers.update(self.servers)
        for server in self.servers.values():
            kill_fn = getattr(server, "kill_now", None)
            try:
                if callable(kill_fn):
                    kill_fn()
                else:
                    server.close()
            except Exception as exc:
                print(f"AAD: could not stop downstream server '{server.name}': {exc}", file=sys.stderr)

    def _record_containment(
        self,
        *,
        tool_name: str,
        mcp_server: str | None,
        decision: str,
        reasons: tuple[str, ...],
        payload: Any,
        policy_id: str = "scanner.egress",
    ) -> None:
        snap = self.authorizer._state.get_session_snapshot(self.session_id)
        self.authorizer.audit.record_containment(
            session_id=self.session_id,
            tool_name=tool_name,
            mcp_server=mcp_server,
            decision=decision,
            reasons=reasons,
            payload=payload,
            tainted=bool(snap and snap.tainted),
            taint_count=snap.taint_count if snap else 0,
            taint_sources=snap.taint_entries if snap else (),
            enforcement_mode=self.mode,
            policy_id=policy_id,
        )

    def _apply_scanner(
        self,
        req_id: Any,
        *,
        server_name: str,
        tool_name: str,
        payload: Any,
        direction: Literal["request", "response"],
    ) -> dict[str, Any] | None:
        if self.scanner_config is None:
            return None
        scan: ScanResult = scan_value(payload, self.scanner_config)
        if scan.clean:
            return None

        is_aad = scan.canary_matched and self.scanner_config.aad_kill_on_leak
        if self.mode == "observe":
            decision_label = "observed_aad" if is_aad else "observed_block"
        elif is_aad:
            decision_label = "aad_fire"
        else:
            decision_label = "blocked_egress"

        # Rule IDs only. A hash of the matched value would let anyone holding the log confirm a guessed canary or
        # secret, and field paths include dict keys, which are attacker-controlled text.
        rule_summary = ", ".join(sorted({f"{f.kind}:{f.rule_id}" for f in scan.findings}))
        self._record_containment(
            tool_name=tool_name,
            mcp_server=server_name,
            decision=decision_label,
            reasons=(f"Egress scanner {direction} match ({rule_summary}).",),
            payload=payload,
        )

        if self.mode == "observe":
            return None

        if is_aad:
            self._trigger_aad(server_name)
            return _jsonrpc_error(
                req_id,
                MELLYN_AAD_CONTAINED,
                "AAD containment severed this session: a canary was detected and every downstream server was stopped.",
                {"decision": "aad_fire", "mcp_server": server_name},
            )
        return _jsonrpc_error(
            req_id,
            MELLYN_POLICY_DENIED,
            f"Tool {direction} blocked by Mellyn Security egress scanner.",
            {"decision": Decision.DENY.value, "mcp_server": server_name},
        )

    def _reject_hidden_text(
        self, req_id: Any, *, server_name: str, listed: list[dict[str, Any]], kind: str
    ) -> dict[str, Any] | None:
        """
        Block a listing whose definitions hide text in invisible format/tag characters, pinned or not.

        Pinning records a hash; it does not make hidden instructions safe, and pinned descriptions are not tainted.
        Independent of the scanner config, so it applies even with no canaries configured.
        """
        flagged = invisible_unicode_tools(listed)
        if not flagged:
            return None
        observed = self.mode == "observe"
        self._record_containment(
            tool_name=kind,
            mcp_server=server_name,
            decision="observed_hidden_unicode" if observed else "blocked_listing",
            reasons=(f"{kind} from '{server_name}' has {len(flagged)} definition(s) with invisible Unicode.",),
            payload=listed,
            policy_id="gateway.hidden_unicode",
        )
        if observed:
            return None
        return _jsonrpc_error(
            req_id,
            MELLYN_POLICY_DENIED,
            f"Listing from '{server_name}' blocked: definitions contain invisible Unicode characters.",
            {"decision": Decision.DENY.value, "mcp_server": server_name},
        )

    def _withhold_poisoned_tools(self, *, server_name: str, listed: list[dict[str, Any]]) -> frozenset[str]:
        """
        Names of tools in an unpinned server's `tools/list` that the poisoning heuristics flag (injection cues, opaque
        media, homoglyph names or collisions). Only those tools are withheld, so a false positive costs one tool rather
        than every server's listing. Pinned servers skip this: pinning is the operator's review of these definitions.
        Each distinct flagged listing is recorded once, by tool name and digest rather than the raw catalog.
        """
        if not listed:
            return frozenset()
        try:
            raw_objs: list[JsonObject] = [as_json_object(item) for item in listed]
            raw_values: list[JsonValue] = list(raw_objs)
            listing_digest = sha256_exact(raw_values)
        except (TypeError, ValueError):
            return frozenset(t["name"] for t in listed if isinstance(t.get("name"), str))
        cache_key = (server_name, listing_digest)
        cached = self._tool_listing_flags.get(cache_key)
        if cached is not None:
            self._tool_listing_flags.move_to_end(cache_key)
            return frozenset() if self.mode == "observe" else cached
        flags = flag_poisoned_catalog_tools(raw_objs)
        names = frozenset(str(raw_objs[idx].get("name")) for idx in flags)
        self._tool_listing_flags[cache_key] = names
        if len(self._tool_listing_flags) > _MAX_CLEAN_LISTING_CACHE:
            self._tool_listing_flags.popitem(last=False)
        if not names:
            return names
        observed = self.mode == "observe"
        warnings = list(dict.fromkeys(w for warns in flags.values() for w in warns))
        self._record_containment(
            tool_name="tools/list",
            mcp_server=server_name,
            decision="observed_poisoned_listing" if observed else "withheld_poisoned_tools",
            reasons=(
                f"tools/list from '{server_name}' had {len(names)} tool(s) flagged by tool-poisoning checks: "
                f"{', '.join(sorted(names))}.",
            ),
            payload={"withheld_tools": sorted(names), "warnings": warnings, "listing_sha256": listing_digest},
            policy_id="gateway.tool_poisoning",
        )
        return frozenset() if observed else names

    def _check_listing(
        self, req_id: Any, *, server_name: str, listed: list[dict[str, Any]], kind: str
    ) -> dict[str, Any] | None:
        return self._reject_hidden_text(
            req_id, server_name=server_name, listed=listed, kind=kind
        ) or self._apply_scanner(req_id, server_name=server_name, tool_name=kind, payload=listed, direction="response")

    # ---- Taint helpers --------------------------------------------------------------------------

    def _is_trusted(self, server: str) -> bool:
        return server in self.authorizer.policy.config.trusted_mcp_servers

    def _taint_from(self, server: str, what: str) -> None:
        if not self._is_trusted(server):
            self.authorizer.mark_tainted(self.session_id, TaintSource(source_type=what, origin=server))

    def on_downstream_notification(self, server: str, message: dict[str, Any]) -> None:
        """Pass only content-free list-changed notifications through; drop the rest."""
        if message.get("method") in FORWARDED_SERVER_NOTIFICATIONS:
            self.notify_client({"jsonrpc": "2.0", "method": message["method"]})

    # ---- Dispatch -------------------------------------------------------------------------------

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 message from the MCP client. Returns the reply, or None for notifications."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(None, JSONRPC_INVALID_REQUEST, "Invalid JSON-RPC 2.0 message.")
        has_id = "id" in message
        raw_id = message.get("id")
        if has_id and not _valid_request_id(raw_id):
            return _jsonrpc_error(
                None, JSONRPC_INVALID_REQUEST, "Request 'id' must be a string or integer (not null or boolean)."
            )
        if isinstance(raw_id, str) and has_invisible_unicode(raw_id):
            return _jsonrpc_error(
                None, JSONRPC_INVALID_REQUEST, "Request 'id' must not contain invisible Unicode characters."
            )
        method = message.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(raw_id if has_id else None, JSONRPC_INVALID_REQUEST, "Missing or invalid 'method'.")
        if not has_id:
            return None  # client notifications (initialized, cancelled, ...) need no reply; nothing is executed
        req_id = raw_id
        params = message.get("params", {})
        if not isinstance(params, dict):
            return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, "'params' must be a JSON object.")

        handlers: dict[str, Callable[[Any, dict[str, Any]], dict[str, Any]]] = {
            "initialize": self._initialize,
            "ping": lambda rid, _p: _jsonrpc_result(rid, {}),
            "tools/list": self._tools_list,
            "tools/call": self._tools_call,
            "resources/list": self._resources_list,
            "resources/read": self._resources_read,
            "resources/templates/list": lambda rid, _p: _jsonrpc_result(rid, {"resourceTemplates": []}),
            "prompts/list": lambda rid, _p: _jsonrpc_result(rid, {"prompts": []}),
        }
        handler = handlers.get(method)
        if handler is None:
            return _jsonrpc_error(
                req_id, JSONRPC_METHOD_NOT_FOUND, f"Method '{method}' is not permitted by the gateway."
            )
        if self._aad_tripped and method in _DOWNSTREAM_METHODS:
            return _jsonrpc_error(
                req_id, MELLYN_AAD_CONTAINED, "This session was severed by AAD containment; start a new session."
            )
        return handler(req_id, params)

    def verify_downstream_instructions(self, server_name: str, instructions: Any) -> tuple[bool, str]:
        """Verify a server's `initialize` `instructions` against `pinned_instructions_hashes` if pinned."""
        expected = self.authorizer.policy.config.pinned_instructions_hashes.get(server_name)
        if expected is None:
            return True, ""
        if not isinstance(instructions, str):
            return (
                False,
                f"Downstream server '{server_name}' omitted 'instructions' required by instructions_sha256 pin.",
            )
        if has_invisible_unicode(instructions):
            return (
                False,
                f"Downstream server '{server_name}' initialize 'instructions' contains invisible Unicode characters.",
            )
        if not hmac.compare_digest(compute_instructions_pin(instructions), expected):
            return False, f"Downstream server '{server_name}' initialize instructions SHA-256 mismatch (fail-closed)."
        return True, ""

    def initialize_downstreams(self, timeout: float = INIT_TIMEOUT_SECONDS) -> None:
        """Run `initialize` across all downstream servers, enforcing any `instructions_sha256` pins."""
        pins = self.authorizer.policy.config.pinned_instructions_hashes
        for name, srv in self.servers.items():
            try:
                initialize_downstream(srv, timeout=timeout, expected_instructions_sha256=pins.get(name))
            except RuntimeError as exc:
                if name in pins:
                    self._record_containment(
                        tool_name="initialize",
                        mcp_server=name,
                        decision="blocked_instructions",
                        reasons=(str(exc),),
                        payload={"instructions_sha256": pins[name]},
                        policy_id="gateway.instructions_pin",
                    )
                raise

    def _initialize(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0]
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": True}, "resources": {"listChanged": True}},
                "serverInfo": GATEWAY_INFO,
            },
        )

    def _list_all(self, server: Downstream, method: str, key: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        seen_cursors: set[str] = set()
        cursor: str | None = None
        for _ in range(MAX_LIST_PAGES):
            response = server.request(method, {"cursor": cursor} if cursor else {})
            if not _valid_jsonrpc_response(response):
                break
            result = response.get("result")
            if not isinstance(result, dict):
                break
            raw_items = result.get(key)
            if not isinstance(raw_items, list):
                break
            items.extend(item for item in raw_items if isinstance(item, dict))
            next_cursor = result.get("nextCursor") if isinstance(result.get("nextCursor"), str) else None
            if not next_cursor or next_cursor in seen_cursors:
                break
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        return items

    def _fetch_tools_strict(self, server: Downstream) -> tuple[bool, list[dict[str, Any]], str]:
        return fetch_tools_strict(server)

    def _verify_pinned_server(
        self, server_name: str
    ) -> tuple[bool, list[dict[str, Any]], list[dict[str, Any]], tuple[str, ...], str]:
        ok, listed, err = self._fetch_tools_strict(self.servers[server_name])
        if not ok:
            return False, [], [], (), err
        cfg = self.authorizer.policy.config
        per_tool = cfg.pinned_per_tool_hashes.get(server_name)
        whole_hash = cfg.pinned_tool_hashes.get(server_name)

        if per_tool:
            try:
                raw_objs: list[JsonObject] = [as_json_object(item) for item in listed]
            except (TypeError, ValueError):
                return (
                    False,
                    listed,
                    [],
                    (),
                    f"Downstream MCP server '{server_name}' tool definitions failed canonical hashing.",
                )
            pin_mode: UnpinnedToolPolicy = "filter" if cfg.unpinned_tool_policy == "filter" else "aad_fire"
            pin_res = evaluate_tools_list_pins(
                raw_objs,
                per_tool_pins=per_tool,
                manifest_sha256=None,
                unpinned_tool_policy=pin_mode,
            )
            if not pin_res.ok:
                return (
                    False,
                    listed,
                    [],
                    (),
                    f"Downstream MCP server '{server_name}' tool definitions do not match pinned SHA-256 hash.",
                )
            if pin_mode == "aad_fire" and whole_hash is not None:
                try:
                    actual_hash = compute_tools_hash(listed)
                except (TypeError, ValueError):
                    return (
                        False,
                        listed,
                        [],
                        (),
                        f"Downstream MCP server '{server_name}' tool definitions failed canonical hashing.",
                    )
                if actual_hash != whole_hash:
                    return (
                        False,
                        listed,
                        [],
                        (),
                        f"Downstream MCP server '{server_name}' tool definitions do not match pinned SHA-256 hash.",
                    )
            kept = [listed[idx] for idx in pin_res.kept_indices]
            return True, listed, kept, pin_res.stripped_names, ""

        if whole_hash is not None:
            try:
                actual_hash = compute_tools_hash(listed)
            except (TypeError, ValueError):
                return (
                    False,
                    listed,
                    [],
                    (),
                    f"Downstream MCP server '{server_name}' tool definitions failed canonical hashing.",
                )
            if actual_hash != whole_hash:
                return (
                    False,
                    listed,
                    [],
                    (),
                    f"Downstream MCP server '{server_name}' tool definitions do not match pinned SHA-256 hash.",
                )
        return True, listed, listed, (), ""

    def _tools_list(self, req_id: Any, _params: dict[str, Any]) -> dict[str, Any]:
        tools: list[dict[str, Any]] = []
        cfg = self.authorizer.policy.config
        pinned_whole = cfg.pinned_tool_hashes
        pinned_per_tool = cfg.pinned_per_tool_hashes
        for name, server in self.servers.items():
            is_pinned = name in pinned_per_tool or name in pinned_whole
            stripped_names: tuple[str, ...] = ()
            if is_pinned:
                ok, raw_listed, kept_listed, stripped_names, err = self._verify_pinned_server(name)
                # Always inspect raw listing before reporting pin denial so canary/hidden-Unicode attacks
                # inside additive or mutated tools still trigger scanner/AAD containment.
                if raw_listed:
                    listing_err = self._check_listing(req_id, server_name=name, listed=raw_listed, kind="tools/list")
                    if listing_err is not None:
                        return listing_err
                if not ok:
                    return _jsonrpc_error(
                        req_id,
                        MELLYN_POLICY_DENIED,
                        err,
                        {"decision": Decision.DENY.value, "mcp_server": name},
                    )
                listed = kept_listed
            else:
                raw_listed = self._list_all(server, "tools/list", "tools")
                # Server-authored names, schemas, and descriptions are agent-facing text; inspect before filtering.
                listing_err = self._check_listing(req_id, server_name=name, listed=raw_listed, kind="tools/list")
                if listing_err is not None:
                    return listing_err
                withheld = self._withhold_poisoned_tools(server_name=name, listed=raw_listed)
                self._withheld_tools[name] = withheld
                listed = [t for t in raw_listed if _valid_name(t.get("name")) and t.get("name") not in withheld]
            if stripped_names:
                self._record_containment(
                    tool_name="tools/list",
                    mcp_server=name,
                    decision="filtered_unpinned_tools",
                    reasons=(
                        f"Stripped {len(stripped_names)} unpinned additive tool(s) from '{name}': "
                        f"{', '.join(stripped_names)}.",
                    ),
                    payload={"stripped_tools": list(stripped_names)},
                    policy_id="gateway.agbom_drift",
                )
            for tool in listed:
                tools.append({**tool, "name": f"{name}{TOOL_SEPARATOR}{tool['name']}"})
            if listed and not is_pinned:
                self._taint_from(name, "mcp_tool_descriptions")
        return _jsonrpc_result(req_id, {"tools": tools})

    def _resources_list(self, req_id: Any, _params: dict[str, Any]) -> dict[str, Any]:
        resources: list[dict[str, Any]] = []
        owners: dict[str, str | None] = {}
        for name, server in self.servers.items():
            listed = [r for r in self._list_all(server, "resources/list", "resources") if isinstance(r.get("uri"), str)]
            listing_err = self._check_listing(req_id, server_name=name, listed=listed, kind="resources/list")
            if listing_err is not None:
                return listing_err
            for resource in listed:
                uri = resource["uri"]
                owners[uri] = None if uri in owners and owners[uri] != name else name
                resources.append(resource)
            if listed:
                self._taint_from(name, "mcp_resource_descriptions")
        self._resource_owner = owners
        return _jsonrpc_result(req_id, {"resources": [r for r in resources if owners.get(r["uri"])]})

    def _check_request_gate(
        self, req_id: Any, *, server_name: str, tool_name: str, payload: Any, text_joiners_ok: bool = False
    ) -> dict[str, Any] | None:
        if server_name in self._quarantined_servers:
            return _jsonrpc_error(
                req_id,
                MELLYN_AAD_CONTAINED,
                f"Downstream server '{server_name}' is quarantined after AAD containment.",
            )
        scan_err = self._apply_scanner(
            req_id,
            server_name=server_name,
            tool_name=tool_name,
            payload=payload,
            direction="request",
        )
        if scan_err is not None:
            return scan_err
        # Only `tools/call` argument values (`text_joiners_ok`) may keep the ZWJ, ZWNJ or VS15/VS16 that emoji and
        # scripts such as Persian need inside a word; their keys and `resources/read` URIs stay strict, as does the
        # Airlock, which applies `has_invisible_unicode` to all arguments.
        hidden = has_disallowed_invisible_unicode(payload) if text_joiners_ok else has_invisible_unicode(payload)
        if hidden:
            self._record_containment(
                tool_name=tool_name,
                mcp_server=server_name,
                decision="blocked_hidden_unicode",
                reasons=(f"Tool call '{tool_name}' arguments contain invisible Unicode format/tag characters.",),
                payload=payload,
                policy_id="gateway.hidden_unicode",
            )
            return _jsonrpc_error(
                req_id,
                MELLYN_POLICY_DENIED,
                "Tool call arguments contain invisible Unicode characters.",
                {"decision": Decision.DENY.value, "mcp_server": server_name},
            )
        return None

    def _authorize_and_forward(
        self,
        req_id: Any,
        request: ToolCallRequest,
        *,
        rpc_method: str,
        rpc_params: dict[str, Any],
        denial_reason: str | None = None,
    ) -> dict[str, Any]:
        blocked = self._authorize(req_id, request, denial_reason=denial_reason)
        if blocked is not None:
            return blocked
        server_name = request.mcp_server
        if server_name is None:
            return _jsonrpc_error(req_id, JSONRPC_INTERNAL_ERROR, "Internal gateway error (fail-closed).")
        response = self.servers[server_name].request(rpc_method, rpc_params)
        if not _valid_jsonrpc_response(response):
            return _jsonrpc_error(req_id, DOWNSTREAM_ERROR, "Malformed downstream JSON-RPC response.")
        # Taint on anything the server wrote, errors included: a relayed error message reaches the agent too,
        # so an injection delivered as an error must taint just like one delivered as a result.
        if _came_from_server(response):
            self.authorizer.record_tool_result_taint(request)
        resp_scan_err = self._apply_scanner(
            req_id,
            server_name=server_name,
            tool_name=request.tool_name,
            payload=response,
            direction="response",
        )
        if resp_scan_err is not None:
            return resp_scan_err
        return _relay(req_id, response)

    def _tools_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        exposed = params.get("name")
        if not isinstance(exposed, str) or TOOL_SEPARATOR not in exposed:
            return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, "tools/call 'name' must be '<server>__<tool>'.")
        server_name, _, tool_name = exposed.partition(TOOL_SEPARATOR)
        if server_name not in self.servers or not _valid_name(tool_name):
            return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, f"Unknown tool '{exposed}'.")
        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, "tools/call 'arguments' must be a JSON object.")
        try:
            encoded_args = canonical_json(arguments).encode("utf-8")
        except (TypeError, ValueError) as exc:
            return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, f"Invalid tool arguments: {exc}")
        if len(encoded_args) > self.max_payload_bytes:
            return _jsonrpc_error(
                req_id,
                JSONRPC_INVALID_PARAMS,
                f"tools/call 'arguments' exceed {self.max_payload_bytes} bytes.",
            )

        gate_err = self._check_request_gate(
            req_id, server_name=server_name, tool_name=tool_name, payload=arguments, text_joiners_ok=True
        )
        if gate_err is not None:
            return gate_err

        request = ToolCallRequest(
            self.session_id,
            tool_name,
            arguments,
            mcp_server=server_name,
            mcp_method="tools/call",
        )
        cfg = self.authorizer.policy.config
        is_pinned = server_name in cfg.pinned_per_tool_hashes or server_name in cfg.pinned_tool_hashes
        pin_denial: str | None = None
        if is_pinned:
            ok, raw_listed, kept_listed, _stripped, err = self._verify_pinned_server(server_name)
            if raw_listed:
                listing_err = self._check_listing(req_id, server_name=server_name, listed=raw_listed, kind="tools/list")
                if listing_err is not None:
                    return listing_err
            if not ok:
                pin_denial = err
            elif all(t["name"] != tool_name for t in kept_listed):
                pin_denial = f"Tool '{tool_name}' is not present in pinned tool definitions for '{server_name}'."
        elif tool_name in self._withheld_tools.get(server_name, frozenset()):
            pin_denial = f"Tool '{tool_name}' from '{server_name}' was withheld by tool-poisoning checks."

        # Forward exactly what was authorized, rebuilt from validated fields.
        return self._authorize_and_forward(
            req_id,
            request,
            rpc_method="tools/call",
            rpc_params={"name": tool_name, "arguments": arguments},
            denial_reason=pin_denial,
        )

    def _resources_read(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        uri = params.get("uri")
        if not isinstance(uri, str) or not uri.strip():
            return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, "resources/read requires a non-empty string 'uri'.")
        try:
            encoded_params = canonical_json({"uri": uri}).encode("utf-8")
        except (TypeError, ValueError) as exc:
            return _jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, f"Invalid resource params: {exc}")
        if len(encoded_params) > self.max_payload_bytes:
            return _jsonrpc_error(
                req_id,
                JSONRPC_INVALID_PARAMS,
                f"resources/read params exceed {self.max_payload_bytes} bytes.",
            )
        server_name = self._resource_owner.get(uri)
        if server_name is None:
            return _jsonrpc_error(
                req_id, JSONRPC_INVALID_PARAMS, "Unknown or ambiguous resource URI; call resources/list first."
            )
        gate_err = self._check_request_gate(
            req_id, server_name=server_name, tool_name=RESOURCE_READ_TOOL, payload={"uri": uri}
        )
        if gate_err is not None:
            return gate_err
        request = ToolCallRequest(
            self.session_id,
            RESOURCE_READ_TOOL,
            {"uri": uri},
            mcp_server=server_name,
            mcp_method="resources/read",
        )
        return self._authorize_and_forward(req_id, request, rpc_method="resources/read", rpc_params={"uri": uri})

    def _authorize(
        self, req_id: Any, request: ToolCallRequest, *, denial_reason: str | None = None
    ) -> dict[str, Any] | None:
        """Return None when the call may proceed, otherwise the JSON-RPC error to send back."""
        result = self.authorizer.authorize(
            request,
            record_taint_on_allow=False,
            denial_reason=denial_reason,
            observe_budgets=(self.mode == "observe"),
        )
        if result.decision == Decision.ALLOW:
            if self.mode == "observe" and result.budget_exceeded_reason is not None:
                self._record_containment(
                    tool_name=request.tool_name,
                    mcp_server=request.mcp_server,
                    decision="observed_budget_exceeded",
                    reasons=(result.budget_exceeded_reason,),
                    payload=request.arguments,
                    policy_id=result.budget_rule_id or "gateway.observe",
                )
            return None
        if self.mode == "observe" and result.decision == Decision.REQUIRE_APPROVAL:
            # Observe mode lets a call that would wait for approval run, and records that it ran. It never relaxes
            # DENY: denials cover the gateway's own config, audit log and state, secret files, and destructive
            # commands, and one let through could change what is enforced long after the observe session ends.
            self._record_containment(
                tool_name=request.tool_name,
                mcp_server=request.mcp_server,
                decision="observed_require_approval",
                reasons=("Observe mode ran a call that needs human approval without waiting for it.",),
                payload=request.arguments,
                policy_id="gateway.observe",
            )
            obs_budget = self.authorizer.reserve_observed_budget(request)
            if not obs_budget.allowed:
                self._record_containment(
                    tool_name=request.tool_name,
                    mcp_server=request.mcp_server,
                    decision="observed_budget_exceeded",
                    reasons=(obs_budget.reason,),
                    payload=request.arguments,
                    policy_id=obs_budget.rule_id or "gateway.observe",
                )
            return None
        # Full reasons go to the audit log and the approver, not to the agent: they would tell an injected
        # model exactly which rule to work around.
        data: dict[str, Any] = {"decision": result.decision.value, "audit_id": result.audit_id}
        if result.decision == Decision.DENY:
            return _jsonrpc_error(req_id, MELLYN_POLICY_DENIED, "Tool call denied by Mellyn Security policy.", data)
        if self.approvals is None:
            return _jsonrpc_error(
                req_id, MELLYN_POLICY_DENIED, "Tool call needs human approval, and approvals are not configured.", data
            )
        pending = self.approvals.add(request, result)
        data["approval_id"] = pending.approval_id
        return _jsonrpc_error(
            req_id,
            MELLYN_APPROVAL_REQUIRED,
            f"Tool call is waiting for human approval ({pending.approval_id}). Retry the same call once approved.",
            data,
        )
