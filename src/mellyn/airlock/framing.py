"""
Thin compatibility shim for bounded framing (`mellyn.transport.framing`) plus Airlock wire helpers.

Architectural invariants:
  - Imports ONLY from `mellyn.core`, `mellyn.transport.framing`, and `mellyn.airlock.models` (+ stdlib).
  - Zero explicit `Any`, zero `print()` / `sys.stdout` writes.
"""

from __future__ import annotations

from collections import OrderedDict

from mellyn.airlock.models import ToolDefinition
from mellyn.core.normalize import JsonObject, JsonValue, exact_json_bytes
from mellyn.transport.framing import (
    DEFAULT_CLI_STDIN_READ_CHUNK_BYTES as DEFAULT_CLI_STDIN_READ_CHUNK_BYTES,
)
from mellyn.transport.framing import (
    DEFAULT_CLI_STDIN_READAHEAD_BYTES as DEFAULT_CLI_STDIN_READAHEAD_BYTES,
)
from mellyn.transport.framing import (
    AsyncByteReader as AsyncByteReader,
)
from mellyn.transport.framing import (
    BoundedLineReader as BoundedLineReader,
)
from mellyn.transport.framing import (
    BoundedStdinReader as BoundedStdinReader,
)
from mellyn.transport.framing import (
    ClientWriter as ClientWriter,
)
from mellyn.transport.framing import (
    RpcId as RpcId,
)


def _jsonrpc_error_bytes(
    rpc_id: RpcId | None,
    code: int,
    message: str,
    data: JsonObject | None = None,
) -> bytes:
    err_obj: JsonObject = {"code": code, "message": message}
    if data is not None:
        err_obj["data"] = data
    envelope: JsonObject = {"jsonrpc": "2.0", "id": rpc_id, "error": err_obj}
    return exact_json_bytes(envelope) + b"\n"


def _remember[K](bounded: OrderedDict[K, None], key: K, limit: int) -> None:
    """Insert `key` as most recent, evicting the oldest entries beyond `limit`."""
    bounded[key] = None
    bounded.move_to_end(key)
    while len(bounded) > limit:
        bounded.popitem(last=False)


def _parse_tools_list_result(result: JsonValue) -> list[ToolDefinition]:
    if not isinstance(result, dict):
        raise ValueError("tools/list result must be a JSON object.")
    raw_tools = result.get("tools")
    if not isinstance(raw_tools, list):
        raise ValueError("tools/list result must include a 'tools' array.")
    defs: list[ToolDefinition] = []
    seen_names: set[str] = set()
    for item in raw_tools:
        if not isinstance(item, dict):
            raise ValueError("Each tools/list entry must be a JSON object.")
        tool = ToolDefinition.model_validate(item)
        if tool.name in seen_names:
            raise ValueError(f"Duplicate tool definition name '{tool.name}' in tools/list.")
        seen_names.add(tool.name)
        defs.append(tool)
    return defs


__all__ = [
    "AsyncByteReader",
    "BoundedLineReader",
    "BoundedStdinReader",
    "ClientWriter",
    "DEFAULT_CLI_STDIN_READAHEAD_BYTES",
    "DEFAULT_CLI_STDIN_READ_CHUNK_BYTES",
    "RpcId",
    "_jsonrpc_error_bytes",
    "_parse_tools_list_result",
    "_remember",
]
