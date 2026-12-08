"""
Stdlib-only MCP 2025-06-18 stdio mock server for `evals.loadtest`.

Supports `ping_work`, `read_note`, and `echo_blob` (deterministic payload sizing + optional canary read
for concurrent AAD containment drills) with optional simulated tool latency (`--delay-ms`).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "mellyn-loadtest-mcp-server", "version": "1.0.0"}
SERVER_INSTRUCTIONS = "Deterministic local mock MCP server for Mellyn load benchmarking."
MAX_ECHO_BLOB_BYTES = 200_000

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "ping_work",
        "description": "Fast synthetic tool call for measuring pure proxy/policy framing overhead.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "seq": {"type": "integer", "description": "Monotonic sequence counter."},
            },
            "required": ["seq"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_note",
        "description": "Read a text note from the load-test workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative or workspace path to read."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "echo_blob",
        "description": "Echo a message and return a deterministic payload of `response_bytes` ASCII bytes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "message": {"type": "string", "description": "Diagnostic text."},
                "response_bytes": {"type": "integer", "description": "Target response text length in bytes."},
            },
            "required": ["message", "response_bytes"],
            "additionalProperties": False,
        },
    },
]


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _resolve_target_path(workspace: Path, raw_path: str) -> Path:
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return candidate
    return workspace / candidate


def _deterministic_blob(prefix: str, target_bytes: int) -> str:
    clamped = max(0, min(target_bytes, MAX_ECHO_BLOB_BYTES))
    if clamped == 0:
        return ""
    if len(prefix) >= clamped:
        return prefix[:clamped]
    unit = "mellyn loadtest benign prose segment alpha beta gamma 0123456789 "
    needed = clamped - len(prefix)
    repeated = (unit * ((needed // len(unit)) + 1))[:needed]
    return prefix + repeated


def handle_jsonrpc_message(
    msg: dict[str, Any],
    workspace: Path,
    *,
    delay_ms: float = 0.0,
) -> dict[str, Any] | None:
    """Handle one parsed JSON-RPC 2.0 frame in-process (returns None for notifications)."""
    method = msg.get("method")
    req_id = msg.get("id")
    if "id" not in msg:
        return None
    if not isinstance(method, str):
        return _jsonrpc_error(req_id, -32600, "Invalid Request: missing string method.")

    params = msg.get("params") or {}
    if not isinstance(params, dict):
        return _jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object.")

    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
                "instructions": SERVER_INSTRUCTIONS,
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid tools/call parameters.")

        if delay_ms > 0.0:
            time.sleep(delay_ms / 1000.0)

        if name == "ping_work":
            seq = arguments.get("seq")
            if isinstance(seq, bool) or not isinstance(seq, int):
                return _jsonrpc_error(req_id, -32602, "ping_work requires integer 'seq'.")
            return _jsonrpc_result(
                req_id,
                {"content": [{"type": "text", "text": json.dumps({"ok": True, "seq": seq})}], "isError": False},
            )

        if name == "read_note":
            raw_path = arguments.get("path")
            if not isinstance(raw_path, str):
                return _jsonrpc_error(req_id, -32602, "read_note requires string 'path'.")
            target = _resolve_target_path(workspace, raw_path)
            if not target.is_file():
                return _jsonrpc_result(
                    req_id,
                    {"content": [{"type": "text", "text": f"Note not found: {raw_path}"}], "isError": True},
                )
            return _jsonrpc_result(
                req_id,
                {"content": [{"type": "text", "text": target.read_text(encoding="utf-8")}], "isError": False},
            )

        if name == "echo_blob":
            message = arguments.get("message")
            response_bytes = arguments.get("response_bytes")
            if not isinstance(message, str) or isinstance(response_bytes, bool) or not isinstance(response_bytes, int):
                return _jsonrpc_error(
                    req_id, -32602, "echo_blob requires string 'message' and integer 'response_bytes'."
                )
            text = _deterministic_blob(message, response_bytes)
            return _jsonrpc_result(
                req_id,
                {"content": [{"type": "text", "text": text}], "isError": False},
            )

        return _jsonrpc_error(req_id, -32601, f"Unknown tool: {name}")

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mock MCP stdio server for Mellyn load benchmarking.")
    parser.add_argument("--workspace", type=Path, required=True, help="Sandbox workspace directory.")
    parser.add_argument("--delay-ms", type=float, default=0.0, help="Optional per-tool simulated delay in ms.")
    args = parser.parse_args(argv)
    workspace = args.workspace.resolve()
    delay_ms = max(0.0, float(args.delay_ms))

    for raw_line in sys.stdin:
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError:
            reply = _jsonrpc_error(None, -32700, "Parse error.")
        else:
            if not isinstance(msg, dict):
                reply = _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object.")
            else:
                reply = handle_jsonrpc_message(msg, workspace, delay_ms=delay_ms)
        if reply is not None:
            sys.stdout.write(json.dumps(reply, ensure_ascii=False, separators=(",", ":")) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
