"""
JSON-RPC 2.0 wire helpers, bounded frame reader, `Downstream` protocol, and MCP initialization/listing checks.

Leaf module of the `mellyn.mcp_gateway` family.
"""

from __future__ import annotations

import hashlib
import io
import time
from collections.abc import Iterator, Mapping, Sequence
from typing import IO, Any, Protocol, TextIO

from mellyn.models import (
    DOWNSTREAM_ERROR,
    DOWNSTREAM_TIMEOUT_SECONDS,
    MAX_LINE_BYTES,
    RESOURCE_READ_TOOL,
    SUPPORTED_PROTOCOL_VERSIONS,
    GatewayLocalError,
    canonical_json,
    jsonrpc_error,
    local_downstream_error,
)

MAX_ARGUMENTS_BYTES = 64 * 1024
DEFAULT_MAX_INBOX_MESSAGES = 256
DEFAULT_MAX_INBOX_BYTES = 8 * 1024 * 1024
MAX_LIST_PAGES = 20
INIT_TIMEOUT_SECONDS = 30.0
TOOL_SEPARATOR = "__"
GATEWAY_INFO = {"name": "mellyn-gateway", "version": "1.0.0"}

# JSON-RPC 2.0 standard and Mellyn Security gateway error codes
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603
MELLYN_APPROVAL_REQUIRED = -32001
MELLYN_POLICY_DENIED = -32003
MELLYN_AAD_CONTAINED = -32099
# Methods that reach a downstream server; all are refused once AAD containment has severed the session.
_DOWNSTREAM_METHODS = frozenset({"tools/list", "tools/call", "resources/list", "resources/read"})

# Content-free notifications that are safe to pass from a downstream server to the client.
FORWARDED_SERVER_NOTIFICATIONS = frozenset({"notifications/tools/list_changed", "notifications/resources/list_changed"})

AAD_EXIT_CODE = 78

_local_downstream_error = local_downstream_error
_jsonrpc_error = jsonrpc_error


def _came_from_server(response: Mapping[str, Any]) -> bool:
    """True when a downstream server wrote this reply (a result OR an error), so its text reaches the agent."""
    return not isinstance(response, GatewayLocalError)


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def compute_tools_hash(tools: Sequence[Mapping[str, Any]]) -> str:
    """
    Compute the deterministic SHA-256 hex digest of a server's `tools/list` definitions.

    Pinning this digest under `[pinned_tool_hashes]` in the policy lets an operator attest that they
    have reviewed a server's tool names, schemas, and descriptions: matching listings do not taint
    the session at turn 0, while any unreviewed change ("rug pull") is rejected fail-closed.
    """
    normalized = sorted((dict(t) for t in tools), key=lambda item: str(item.get("name", "")))
    return hashlib.sha256(canonical_json({"tools": normalized}).encode("utf-8")).hexdigest()


class Downstream(Protocol):
    """One downstream MCP server, as the gateway sees it."""

    name: str

    def request(
        self, method: str, params: dict[str, Any], timeout: float = DOWNSTREAM_TIMEOUT_SECONDS
    ) -> dict[str, Any]:
        """Return the server's JSON-RPC response with the matching ID, or a GatewayLocalError if it never answered."""
        ...

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None: ...

    def close(self) -> None: ...


def _valid_request_id(req_id: Any) -> bool:
    """MCP base protocol: request IDs must be strings or integers, excluding booleans and null."""
    return isinstance(req_id, str | int) and not isinstance(req_id, bool)


def _valid_jsonrpc_response(response: Mapping[str, Any]) -> bool:
    """A JSON-RPC 2.0 response must declare '2.0' and carry exclusively 'result' or a dict 'error'."""
    if response.get("jsonrpc") != "2.0":
        return False
    has_result = "result" in response
    has_error = "error" in response
    if has_result == has_error:
        return False
    if has_error and not isinstance(response["error"], dict):
        return False
    return True


def _valid_name(name: Any) -> bool:
    if not isinstance(name, str) or not 0 < len(name) <= 128:
        return False
    if not name.isprintable() or name.isspace():
        return False
    return name != RESOURCE_READ_TOOL and "/" not in name


def _relay(req_id: Any, response: dict[str, Any]) -> dict[str, Any]:
    """Re-address a downstream response to the client's request ID, keeping only result or a sanitized error."""
    if not _valid_jsonrpc_response(response):
        return _jsonrpc_error(req_id, DOWNSTREAM_ERROR, "Malformed downstream JSON-RPC response.")
    if "result" in response:
        return _jsonrpc_result(req_id, response["result"])
    error = response["error"]
    code = (
        error.get("code")
        if isinstance(error.get("code"), int) and not isinstance(error.get("code"), bool)
        else (DOWNSTREAM_ERROR)
    )
    message = error.get("message") if isinstance(error.get("message"), str) else "Downstream server error."
    return _jsonrpc_error(req_id, code, message[:1000])


def iter_bounded_frames(
    stream: IO[bytes] | TextIO, *, max_line_bytes: int = MAX_LINE_BYTES
) -> Iterator[tuple[bytes | None, bool]]:
    """
    Yield `(frame_bytes, oversized)` from a newline-delimited stream without unbounded buffering.

    Reads bounded chunks (`min(65536, max_line_bytes + 2)`), measures limits strictly in UTF-8 bytes
    (never Unicode codepoints), and drains any oversized frame through its `\\n` delimiter while
    discarding excess bytes immediately. Empty/whitespace-only frames within the limit are skipped.
    """
    if max_line_bytes <= 0:
        raise ValueError("max_line_bytes must be positive.")
    chunk_limit = min(65536, max_line_bytes + 2)
    bstream = getattr(stream, "buffer", None)
    if bstream is not None:
        raw_source: Any = bstream
        is_bytes = True
    else:
        raw_source = stream
        is_bytes = isinstance(stream, io.RawIOBase | io.BufferedIOBase)

    while True:
        buf = bytearray()
        oversized = False
        got_any = False
        while True:
            piece = raw_source.readline(chunk_limit)
            if not piece:
                break
            got_any = True
            chunk_bytes = piece if is_bytes else str(piece).encode("utf-8", errors="surrogatepass")
            ended = chunk_bytes.endswith(b"\n")
            if not oversized:
                if len(buf) + len(chunk_bytes) > max_line_bytes + 2:
                    oversized = True
                    buf.clear()
                else:
                    buf.extend(chunk_bytes)
            if ended:
                break
        if not got_any:
            return
        if oversized:
            yield None, True
            continue
        payload = bytes(buf).rstrip(b"\r\n")
        if len(payload) > max_line_bytes:
            yield None, True
            continue
        stripped = payload.strip()
        if not stripped:
            continue
        yield stripped, False


def fetch_tools_strict(
    server: Downstream,
    *,
    deadline: float | None = None,
    label_prefix: str = "Downstream MCP server",
    include_error_detail: bool = False,
    out_instructions: list[str] | None = None,
) -> tuple[bool, list[dict[str, Any]], str]:
    """
    Fetch a complete, error-free `tools/list` from `server`.
    Requires every page to return a valid JSON-RPC result, every tool entry to carry a valid
    non-reserved unique name, and pagination to finish cleanly within `MAX_LIST_PAGES`.
    """
    items: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    seen_cursors: set[str] = set()
    cursor: str | None = None
    for _ in range(MAX_LIST_PAGES):
        params = {"cursor": cursor} if cursor else {}
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False, [], f"Timed out fetching tools/list from '{server.name}'."
            response = server.request("tools/list", params, timeout=remaining)
        else:
            response = server.request("tools/list", params)
        if not _valid_jsonrpc_response(response) or not isinstance(response.get("result"), dict):
            err = response.get("error") if isinstance(response, dict) else None
            detail = f" ({err})" if include_error_detail and isinstance(err, dict) else ""
            return False, [], f"{label_prefix} '{server.name}' did not return a valid tools/list result{detail}."
        if out_instructions is not None:
            raw_list_instr = response["result"].get("instructions")
            if isinstance(raw_list_instr, str):
                out_instructions.append(raw_list_instr)
        raw_tools = response["result"].get("tools")
        if not isinstance(raw_tools, list):
            return False, [], f"{label_prefix} '{server.name}' returned a malformed tools array."
        for entry in raw_tools:
            if not isinstance(entry, dict) or not _valid_name(entry.get("name")):
                return False, [], f"{label_prefix} '{server.name}' returned an invalid tool definition."
            tname = entry["name"]
            if tname in seen_names:
                return False, [], f"{label_prefix} '{server.name}' returned duplicate tool '{tname}'."
            seen_names.add(tname)
            items.append(dict(entry))
        next_cursor = response["result"].get("nextCursor")
        if next_cursor is None or next_cursor == "":
            return True, items, ""
        if not isinstance(next_cursor, str) or next_cursor in seen_cursors:
            return False, [], f"{label_prefix} '{server.name}' returned an invalid pagination cursor."
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    return False, [], f"{label_prefix} '{server.name}' exceeded MAX_LIST_PAGES ({MAX_LIST_PAGES})."


def initialize_downstream(
    server: Downstream,
    timeout: float = INIT_TIMEOUT_SECONDS,
    *,
    out_instructions: list[str] | None = None,
) -> None:
    """Run the MCP handshake with a downstream server. Raises RuntimeError if it fails."""
    response = server.request(
        "initialize",
        {"protocolVersion": SUPPORTED_PROTOCOL_VERSIONS[0], "capabilities": {}, "clientInfo": GATEWAY_INFO},
        timeout=timeout,
    )
    if not _valid_jsonrpc_response(response) or not isinstance(response.get("result"), dict):
        raise RuntimeError(f"Downstream server '{server.name}' failed to initialize: {response.get('error')}")
    if out_instructions is not None:
        raw_init_instr = response["result"].get("instructions")
        if isinstance(raw_init_instr, str):
            out_instructions.append(raw_init_instr)
    negotiated = response["result"].get("protocolVersion")
    if not isinstance(negotiated, str) or negotiated not in SUPPORTED_PROTOCOL_VERSIONS:
        raise RuntimeError(f"Downstream server '{server.name}' negotiated unsupported protocolVersion: {negotiated!r}")
    server.notify("notifications/initialized")
