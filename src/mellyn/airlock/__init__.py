"""Mellyn airlock zone: strict JSON-RPC wire models and pure fail-closed policy evaluation engine."""

from mellyn.airlock.engine import (
    compute_instructions_pin,
    compute_manifest_pin,
    compute_tool_pin,
    evaluate_tool_call,
    evaluate_tool_response,
    verify_tools_list,
)
from mellyn.airlock.framing import (
    BoundedLineReader,
    ClientWriter,
)
from mellyn.airlock.models import (
    AirlockPolicy,
    JsonRpcErrorObject,
    JsonRpcErrorResponse,
    JsonRpcMessage,
    JsonRpcNotification,
    JsonRpcRequest,
    JsonRpcSuccessResponse,
    ToolCallParams,
    ToolDefinition,
    ToolPolicyRule,
    parse_airlock_policy_toml,
    parse_jsonrpc_bytes,
    parse_jsonrpc_message,
)
from mellyn.airlock.process import build_minimal_subprocess_env
from mellyn.airlock.proxy import (
    AAD_EXIT_CODE,
    AirlockProxy,
    InFlightRequest,
)

__all__ = [
    "AAD_EXIT_CODE",
    "AirlockPolicy",
    "AirlockProxy",
    "BoundedLineReader",
    "ClientWriter",
    "InFlightRequest",
    "JsonRpcErrorObject",
    "JsonRpcErrorResponse",
    "JsonRpcMessage",
    "JsonRpcNotification",
    "JsonRpcRequest",
    "JsonRpcSuccessResponse",
    "ToolCallParams",
    "ToolDefinition",
    "ToolPolicyRule",
    "build_minimal_subprocess_env",
    "compute_instructions_pin",
    "compute_manifest_pin",
    "compute_tool_pin",
    "evaluate_tool_call",
    "evaluate_tool_response",
    "parse_airlock_policy_toml",
    "parse_jsonrpc_bytes",
    "parse_jsonrpc_message",
    "verify_tools_list",
]
