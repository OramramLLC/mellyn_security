"""
Strict JSON-RPC 2.0 wire schemas and AirlockPolicy models.

Invariants enforced (per AGENTS.md):
  - `ConfigDict(extra="forbid", strict=True, frozen=True)` on EVERY Pydantic model.
  - Zero `Any` on wire fields (`id`, `method`, `params`, `tool_name`, `result`, `error`).
  - Rejects boolean coercion for `int` IDs/codes, non-finite floats (`NaN`/`Inf`), and
    ambiguous response envelopes containing both `result` and `error`.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

from mellyn.core.arg_rules import DEFAULT_MAX_ARG_REGEX_CHARS, CompiledArgRules, compile_arg_rules
from mellyn.core.budgets import CallBudgetConfig
from mellyn.core.normalize import JsonObject, JsonValue
from mellyn.core.schemas import check_finite_json, dump_json_object
from mellyn.core.strict_input import strict_json_loads

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_PROTOCOL_VERSION_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _reject_control_chars(value: str, what: str) -> str:
    # Tool names and ids end up in audit records and IR reports; newlines or controls could forge lines.
    if _CONTROL_CHARS_RE.search(value):
        raise ValueError(f"{what} cannot contain control characters.")
    return value


def _reject_optional_control_chars(value: str | None, what: str) -> str | None:
    return _reject_control_chars(value, what) if value is not None else None


class _StrictAirlockModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class _MetaParamsModel(_StrictAirlockModel):
    """Base model for control-method params that accept an optional finite-JSON `_meta` field."""

    meta: JsonObject | None = Field(default=None, alias="_meta")

    @field_validator("meta")
    @classmethod
    def _validate_meta(cls, v: JsonObject | None) -> JsonObject | None:
        if v is not None:
            check_finite_json(v)
        return v


class JsonRpcRequest(_StrictAirlockModel):
    """Strict JSON-RPC 2.0 request frame (requires non-null, non-bool int|str id)."""

    jsonrpc: Literal["2.0"]
    id: int | str
    method: str = Field(min_length=1)
    params: JsonObject = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, v: int | str) -> int | str:
        if isinstance(v, bool):
            raise ValueError("JSON-RPC request id cannot be a boolean.")
        if isinstance(v, str) and not v:
            raise ValueError("JSON-RPC request string id cannot be empty.")
        return v

    @field_validator("method")
    @classmethod
    def _validate_method(cls, v: str) -> str:
        return _reject_control_chars(v, "JSON-RPC method")

    @field_validator("params")
    @classmethod
    def _validate_params(cls, v: JsonObject) -> JsonObject:
        check_finite_json(v)
        return v


class JsonRpcNotification(_StrictAirlockModel):
    """Strict JSON-RPC 2.0 notification frame (must omit `id`)."""

    jsonrpc: Literal["2.0"]
    method: str = Field(min_length=1)
    params: JsonObject = Field(default_factory=dict)

    @field_validator("method")
    @classmethod
    def _validate_method(cls, v: str) -> str:
        return _reject_control_chars(v, "JSON-RPC method")

    @field_validator("params")
    @classmethod
    def _validate_params(cls, v: JsonObject) -> JsonObject:
        check_finite_json(v)
        return v


class JsonRpcErrorObject(_StrictAirlockModel):
    """Strict JSON-RPC 2.0 error object."""

    code: int
    message: str
    data: JsonValue = None

    @field_validator("code")
    @classmethod
    def _validate_code(cls, v: int) -> int:
        if isinstance(v, bool):
            raise ValueError("JSON-RPC error code cannot be a boolean.")
        return v

    @field_validator("data")
    @classmethod
    def _validate_data(cls, v: JsonValue) -> JsonValue:
        return check_finite_json(v)


class JsonRpcSuccessResponse(_StrictAirlockModel):
    """Strict JSON-RPC 2.0 success response (`result` only, non-null `id`)."""

    jsonrpc: Literal["2.0"]
    id: int | str
    result: JsonValue

    @field_validator("id")
    @classmethod
    def _validate_id(cls, v: int | str) -> int | str:
        if isinstance(v, bool):
            raise ValueError("JSON-RPC response id cannot be a boolean.")
        return v

    @field_validator("result")
    @classmethod
    def _validate_result(cls, v: JsonValue) -> JsonValue:
        return check_finite_json(v)


class JsonRpcErrorResponse(_StrictAirlockModel):
    """Strict JSON-RPC 2.0 error response (`error` only)."""

    jsonrpc: Literal["2.0"]
    id: int | str | None
    error: JsonRpcErrorObject

    @field_validator("id")
    @classmethod
    def _validate_id(cls, v: int | str | None) -> int | str | None:
        if isinstance(v, bool):
            raise ValueError("JSON-RPC error response id cannot be a boolean.")
        return v


type JsonRpcMessage = JsonRpcRequest | JsonRpcNotification | JsonRpcSuccessResponse | JsonRpcErrorResponse


def parse_jsonrpc_message(raw: JsonObject) -> JsonRpcMessage:
    """Discriminate and validate a JSON-RPC 2.0 request, notification, success response, or error response."""
    has_method = "method" in raw
    has_result = "result" in raw
    has_error = "error" in raw

    if has_method:
        if has_result or has_error:
            raise ValueError("JSON-RPC request/notification cannot contain 'result' or 'error'.")
        if "id" in raw:
            return JsonRpcRequest.model_validate(raw)
        return JsonRpcNotification.model_validate(raw)

    if has_result and has_error:
        raise ValueError("JSON-RPC response cannot contain both 'result' and 'error'.")
    if has_result:
        return JsonRpcSuccessResponse.model_validate(raw)
    if has_error:
        return JsonRpcErrorResponse.model_validate(raw)
    raise ValueError("Unrecognized JSON-RPC 2.0 frame: missing 'method', 'result', or 'error'.")


def parse_jsonrpc_bytes(data: bytes | str) -> JsonRpcMessage:
    """Strictly decode raw UTF-8 JSON bytes/text (no duplicate keys, constants, or deep nesting) and validate."""
    parsed = strict_json_loads(data)
    if not isinstance(parsed, dict):
        raise ValueError("JSON-RPC frame must be a JSON object.")
    return parse_jsonrpc_message(parsed)


class ToolDefinition(_StrictAirlockModel):
    """MCP downstream tool manifest descriptor pinned by AgBOM (fields per the MCP 2025-06-18 `Tool` type)."""

    name: str = Field(min_length=1)
    title: str | None = None
    description: str = ""
    inputSchema: JsonObject = Field(default_factory=dict)
    outputSchema: JsonObject | None = None
    annotations: JsonObject | None = None
    meta: JsonObject | None = Field(default=None, alias="_meta")

    def wire_dict(self) -> JsonObject:
        """The definition as it appears on the wire (`_meta` alias, unset optional fields omitted)."""
        return dump_json_object(self, by_alias=True, exclude_none=True)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        return _reject_control_chars(v, "Tool name")

    @field_validator("inputSchema", "outputSchema", "annotations", "meta")
    @classmethod
    def _validate_json_fields(cls, v: JsonObject | None) -> JsonObject | None:
        if v is not None:
            check_finite_json(v)
        return v


class ToolCallParams(_StrictAirlockModel):
    """Validated `tools/call` params envelope."""

    name: str = Field(min_length=1)
    arguments: JsonObject = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        return _reject_control_chars(v, "tools/call name")

    @field_validator("arguments")
    @classmethod
    def _validate_arguments(cls, v: JsonObject) -> JsonObject:
        check_finite_json(v)
        return v


# MCP 2025-11-25 `Icon.src`: "May be an HTTP/HTTPS URL or a `data:` URI with Base64-encoded image data." No size limit
# is set here; a large `data:` URI is still bounded by the policy's `max_payload_bytes` frame cap.
_ICON_SRC_SCHEMES: tuple[str, ...] = ("https:", "http:", "data:")


class ClientIcon(_StrictAirlockModel):
    """Strict MCP 2025-11-25 `Icon` inside `clientInfo.icons`."""

    src: str = Field(min_length=1)
    mimeType: str | None = Field(default=None, min_length=1, max_length=128)
    sizes: list[str] | None = Field(default=None, max_length=32)
    theme: Literal["light", "dark"] | None = None

    @field_validator("src")
    @classmethod
    def _validate_src(cls, v: str) -> str:
        _reject_control_chars(v, "clientInfo.icons[].src")
        if not v.lower().startswith(_ICON_SRC_SCHEMES):
            raise ValueError("clientInfo.icons[].src must be an http(s) URL or a data: URI.")
        return v

    @field_validator("mimeType")
    @classmethod
    def _validate_mime_type(cls, v: str | None) -> str | None:
        return _reject_optional_control_chars(v, "clientInfo.icons[].mimeType")

    @field_validator("sizes")
    @classmethod
    def _validate_sizes(cls, v: list[str] | None) -> list[str] | None:
        for size in v or ():
            if not 1 <= len(size) <= 32:
                raise ValueError("clientInfo.icons[].sizes entries must be 1-32 characters.")
            _reject_control_chars(size, "clientInfo.icons[].sizes")
        return v


class ClientImplementationInfo(_StrictAirlockModel):
    """Strict MCP client implementation metadata inside `initialize.params.clientInfo`.

    Covers the `Implementation` fields of MCP 2025-06-18 (`name`, `version`, `title`) and those added in 2025-11-25
    (`icons`, `websiteUrl`, `description`). Anything else is still rejected.
    """

    name: str = Field(min_length=1, max_length=256)
    version: str = Field(min_length=1, max_length=128)
    title: str | None = Field(default=None, max_length=256)
    icons: list[ClientIcon] | None = Field(default=None, max_length=32)
    websiteUrl: str | None = Field(default=None, min_length=1, max_length=2048)
    description: str | None = Field(default=None, max_length=4096)

    @field_validator("name", "version")
    @classmethod
    def _validate_required_text(cls, v: str, info: ValidationInfo) -> str:
        return _reject_control_chars(v, f"clientInfo.{info.field_name}")

    @field_validator("title", "websiteUrl", "description")
    @classmethod
    def _validate_optional_text(cls, v: str | None, info: ValidationInfo) -> str | None:
        return _reject_optional_control_chars(v, f"clientInfo.{info.field_name}")


class InitializeParams(_MetaParamsModel):
    """Strict MCP 2025-06-18 `initialize` request parameters (minimal `{}` supported, supplied fields validated)."""

    protocolVersion: str | None = Field(default=None, min_length=1, max_length=64)
    capabilities: JsonObject | None = None
    clientInfo: ClientImplementationInfo | None = None

    @model_validator(mode="before")
    @classmethod
    def _reject_explicit_nulls(cls, data: object) -> object:
        if isinstance(data, dict):
            for key in ("protocolVersion", "capabilities", "clientInfo"):
                if key in data and data[key] is None:
                    raise ValueError(f"initialize.{key} cannot be null when provided.")
        return data

    @field_validator("protocolVersion")
    @classmethod
    def _validate_protocol_version(cls, v: str | None) -> str | None:
        if v is not None and _PROTOCOL_VERSION_RE.fullmatch(v) is None:
            raise ValueError("protocolVersion must contain only ASCII alphanumerics, '.', '_', or '-'.")
        return v

    @field_validator("capabilities")
    @classmethod
    def _validate_capabilities(cls, v: JsonObject | None) -> JsonObject | None:
        if v is not None:
            check_finite_json(v)
        return v


class PingParams(_MetaParamsModel):
    """Strict MCP `ping` request parameters (`{}` or optional `_meta`)."""


class ListCursorParams(_MetaParamsModel):
    """Strict MCP paginated list parameters for `tools/list` and `resources/list`."""

    cursor: str | None = Field(default=None, min_length=1, max_length=1024)

    @field_validator("cursor")
    @classmethod
    def _validate_cursor(cls, v: str | None) -> str | None:
        return _reject_optional_control_chars(v, "cursor")


class InitializedNotificationParams(_MetaParamsModel):
    """Strict MCP `notifications/initialized` parameters (`{}` or optional `_meta`)."""


class CancelledNotificationParams(_MetaParamsModel):
    """Strict MCP `notifications/cancelled` parameters.

    `requestId` is required in MCP 2025-06-18 but optional in 2025-11-25 (omitted when a task is cancelled), so it may
    be left out; an explicit `null` is still rejected because it is not a valid request id.
    """

    requestId: int | str | None = None
    reason: str | None = Field(default=None, max_length=1024)

    @model_validator(mode="before")
    @classmethod
    def _reject_null_request_id(cls, data: object) -> object:
        if isinstance(data, dict) and "requestId" in data and data["requestId"] is None:
            raise ValueError("notifications/cancelled requestId cannot be null when provided.")
        return data

    @field_validator("requestId")
    @classmethod
    def _validate_request_id(cls, v: int | str | None) -> int | str | None:
        if isinstance(v, bool):
            raise ValueError("notifications/cancelled requestId cannot be a boolean.")
        if isinstance(v, str):
            if not v:
                raise ValueError("notifications/cancelled requestId cannot be empty.")
            _reject_control_chars(v, "notifications/cancelled requestId")
        return v

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, v: str | None) -> str | None:
        return _reject_optional_control_chars(v, "notifications/cancelled reason")


_CONTROL_PARAM_MODELS: dict[str, type[_StrictAirlockModel]] = {
    "initialize": InitializeParams,
    "ping": PingParams,
    "tools/list": ListCursorParams,
    "resources/list": ListCursorParams,
    "notifications/initialized": InitializedNotificationParams,
    "notifications/cancelled": CancelledNotificationParams,
}


def validate_control_params(method: str, params: JsonObject) -> str | None:
    """Validate allowlisted MCP control-method params against strict schema; return error string or None."""
    model_cls = _CONTROL_PARAM_MODELS.get(method)
    if model_cls is None:
        return None
    try:
        model_cls.model_validate(params)
    except ValidationError as exc:
        return f"Invalid params for '{method}' ({exc.error_count()} validation error(s))."
    return None


class ToolPolicyRule(_StrictAirlockModel):
    """Per-tool constraints enforced by `airlock.engine.evaluate_tool_call`."""

    name: str = Field(min_length=1)
    allowed: bool = True
    max_calls: int | None = Field(default=None, ge=1)
    max_payload_bytes: int | None = Field(default=None, ge=1)
    # When set, any top-level argument not listed here (or in `path_arg_names`) is denied.
    allowed_arg_names: list[str] | None = None
    path_arg_names: list[str] = Field(default_factory=list)
    # Keys the engine would otherwise treat as paths by name (e.g. a translation `target`); `file:` URIs under
    # these keys are still checked.
    non_path_arg_names: list[str] = Field(default_factory=list)
    allowed_path_roots: list[str] = Field(default_factory=list)
    # On by default: guardrail paths (`.git/`, `.github/`, `AGENTS.md`, ...) are denied unless a rule opts out.
    block_guardrail_paths: bool = True
    arg_regex_rules: dict[str, str] = Field(default_factory=dict)
    arg_deny_regex_rules: dict[str, str] = Field(default_factory=dict)
    max_arg_regex_chars: int = Field(default=DEFAULT_MAX_ARG_REGEX_CHARS, ge=1)
    _compiled_arg_rules: CompiledArgRules | None = PrivateAttr(default=None)
    _compiled_arg_rules_key: tuple[object, ...] | None = PrivateAttr(default=None)

    def _rules_cache_key(self) -> tuple[object, ...]:
        return (
            tuple(self.allowed_arg_names) if self.allowed_arg_names is not None else None,
            tuple(self.arg_regex_rules.items()),
            tuple(self.arg_deny_regex_rules.items()),
            self.max_arg_regex_chars,
        )

    @property
    def compiled_arg_rules(self) -> CompiledArgRules:
        """Compiled argument-name and regex rules, lazily rebuilt if copied via `model_copy`."""
        key = self._rules_cache_key()
        if self._compiled_arg_rules is None or self._compiled_arg_rules_key != key:
            compiled = compile_arg_rules(
                allowed_arg_names=self.allowed_arg_names,
                arg_regex_rules=self.arg_regex_rules,
                arg_deny_regex_rules=self.arg_deny_regex_rules,
                max_arg_chars=self.max_arg_regex_chars,
            )
            self._compiled_arg_rules = compiled
            self._compiled_arg_rules_key = key
        return self._compiled_arg_rules

    @model_validator(mode="after")
    def _path_and_non_path_names_are_disjoint(self) -> ToolPolicyRule:
        overlap = sorted(set(self.path_arg_names) & set(self.non_path_arg_names))
        if overlap:
            raise ValueError(f"Arguments cannot be in both path_arg_names and non_path_arg_names: {overlap}")
        return self

    @model_validator(mode="after")
    def _compile_regexes(self) -> ToolPolicyRule:
        compiled = compile_arg_rules(
            allowed_arg_names=self.allowed_arg_names,
            arg_regex_rules=self.arg_regex_rules,
            arg_deny_regex_rules=self.arg_deny_regex_rules,
            max_arg_chars=self.max_arg_regex_chars,
        )
        self._compiled_arg_rules = compiled
        self._compiled_arg_rules_key = self._rules_cache_key()
        return self


class AirlockPolicy(_StrictAirlockModel):
    """Strict, fail-closed policy governing AgBOM pins, tool allowlists, path bounds, and egress rules."""

    policy_id: str = Field(default="default", min_length=1)
    allowed_tools: list[str] = Field(default_factory=list)
    agbom_pins: dict[str, str] = Field(default_factory=dict)
    manifest_sha256: str | None = None
    unpinned_tool_policy: Literal["aad_fire", "filter"] = "aad_fire"
    # Pin for the server's `initialize` `instructions` text (`engine.compute_instructions_pin`). Without a pin the
    # proxy strips `instructions` (unpinned text the model would read); a mismatch with a pin fires AAD.
    instructions_sha256: str | None = None
    max_payload_bytes: int = Field(default=65_536, ge=1)
    workspace_roots: list[str] = Field(default_factory=list)
    tool_rules: dict[str, ToolPolicyRule] = Field(default_factory=dict)
    canary_tokens: list[str] = Field(default_factory=list)
    blocked_patterns: list[str] = Field(default_factory=list)
    entropy_threshold: float = Field(default=4.0, gt=0.0, allow_inf_nan=False)
    min_entropy_length: int = Field(default=20, ge=8)
    allow_resources_read: bool = False
    # `--mode observe` forwards every policy violation (it only records them), so the reviewed policy must opt in
    # as well as the launch arguments: editing an MCP client's launch command alone cannot switch enforcement off.
    allow_observe_mode: bool = False
    max_tool_calls_per_session: int | None = Field(default=None, ge=1)
    max_calls_per_tool: dict[str, int] = Field(default_factory=dict)
    burst_window_seconds: float | None = Field(default=None, gt=0.0, allow_inf_nan=False)
    max_calls_per_burst_window: int | None = Field(default=None, ge=1)
    _compiled_budget: CallBudgetConfig | None = PrivateAttr(default=None)
    _compiled_budget_key: tuple[object, ...] | None = PrivateAttr(default=None)
    # Set at startup by `with_owned_files`, never read from the TOML: the policy file and audit ledger the proxy
    # runs with, as `(path, suffixes)` pairs for `mellyn.egress.guards.owned_file_entries`.
    _owned_files: tuple[tuple[Path, tuple[str, ...]], ...] = PrivateAttr(default=())

    def _build_budget_config(self) -> CallBudgetConfig:
        merged_per_tool: dict[str, int] = dict(self.max_calls_per_tool)
        for tname, rule in self.tool_rules.items():
            if rule.max_calls is None:
                continue
            existing = merged_per_tool.get(tname)
            if existing is not None and existing != rule.max_calls:
                raise ValueError(f"Conflicting max_calls for tool '{tname}' between max_calls_per_tool and tool_rules.")
            merged_per_tool[tname] = rule.max_calls
        return CallBudgetConfig(
            max_tool_calls_per_session=self.max_tool_calls_per_session,
            max_calls_per_tool=merged_per_tool,
            burst_window_seconds=self.burst_window_seconds,
            max_calls_per_burst_window=self.max_calls_per_burst_window,
        )

    def _budget_cache_key(self) -> tuple[object, ...]:
        return (
            self.max_tool_calls_per_session,
            tuple(sorted(self.max_calls_per_tool.items())),
            self.burst_window_seconds,
            self.max_calls_per_burst_window,
            tuple(sorted((k, v.max_calls) for k, v in self.tool_rules.items())),
        )

    @property
    def call_budget_config(self) -> CallBudgetConfig:
        """Compiled call budget configuration for this policy."""
        key = self._budget_cache_key()
        if self._compiled_budget is None or self._compiled_budget_key != key:
            self._compiled_budget = self._build_budget_config()
            self._compiled_budget_key = key
        return self._compiled_budget

    @model_validator(mode="after")
    def _validate_budgets(self) -> AirlockPolicy:
        self._compiled_budget = self._build_budget_config()
        self._compiled_budget_key = self._budget_cache_key()
        return self

    @property
    def owned_files(self) -> tuple[tuple[Path, tuple[str, ...]], ...]:
        return self._owned_files

    def with_owned_files(self, files: Iterable[tuple[Path, tuple[str, ...]]]) -> AirlockPolicy:
        """A copy whose path checks also refuse writes to `files` (the proxy's own policy file and audit ledger)."""
        copy = self.model_copy()
        copy._owned_files = (*self._owned_files, *files)
        return copy

    @model_validator(mode="after")
    def _tool_rule_keys_match_names(self) -> AirlockPolicy:
        for key, rule in self.tool_rules.items():
            if rule.name != key:
                raise ValueError(f"tool_rules[{key!r}] has name {rule.name!r}; the key and name must match.")
        return self

    @field_validator("manifest_sha256", "instructions_sha256")
    @classmethod
    def _validate_manifest_hash(cls, v: str | None) -> str | None:
        if v is not None and not _SHA256_HEX_RE.fullmatch(v):
            raise ValueError("Pinned digests must be 64-character lowercase hex.")
        return v

    @field_validator("agbom_pins")
    @classmethod
    def _validate_pins(cls, v: dict[str, str]) -> dict[str, str]:
        for tool_name, digest in v.items():
            if not tool_name:
                raise ValueError("agbom_pins tool names cannot be empty.")
            if not _SHA256_HEX_RE.fullmatch(digest):
                raise ValueError(f"agbom_pins[{tool_name!r}] must be a 64-character lowercase hex digest.")
        return v

    @field_validator("blocked_patterns")
    @classmethod
    def _validate_blocked_patterns(cls, v: list[str]) -> list[str]:
        for pattern in v:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid blocked_patterns regex {pattern!r}: {exc}") from exc
        return v


def parse_airlock_policy_toml(toml_text: str) -> AirlockPolicy:
    """
    Strictly parse TOML policy text with the standard-library `tomllib`, without performing any file I/O.

    TOML (unlike YAML) rejects duplicate keys, so a policy cannot silently redefine `allowed_tools`.
    """
    parsed = tomllib.loads(toml_text)
    return AirlockPolicy.model_validate(parsed)
