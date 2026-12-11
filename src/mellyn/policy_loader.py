"""Fail-closed TOML/JSON policy loader for Mellyn Security."""

from __future__ import annotations

import json
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

from mellyn.core.arg_rules import DEFAULT_MAX_ARG_REGEX_CHARS
from mellyn.core.strict_input import StrictJsonError, strict_json_loads
from mellyn.models import Decision, RiskTier, TaintLevel
from mellyn.policy import (
    DEFAULT_TOOL_RISK_TIERS,
    DEFAULT_UNTRUSTED_CONTENT_TOOLS,
    PolicyConfig,
    ScopedRule,
    ToolCapability,
)

MAX_POLICY_BYTES = 256 * 1024

_ALLOWED_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "allowed_mcp_servers",
        "trusted_mcp_servers",
        "workspace_mcp_servers",
        "allow_workspace_tainted_doc_writes",
        "untrusted_content_tools",
        "allowed_egress_domains",
        "egress_unknown_domain_require_approval",
        "protected_paths",
        "tool_risk_tiers",
        "tool_capabilities",
        "server_presets",
        "pinned_tool_hashes",
        "pinned_per_tool_hashes",
        "pinned_instructions_hashes",
        "unpinned_tool_policy",
        "scoped_rules",
        "injection_escalate_threshold",
        "injection_deny_threshold",
        "deny_on_dlp_secret",
        "max_tool_calls_per_session",
        "max_calls_per_tool",
        "burst_window_seconds",
        "max_calls_per_burst_window",
    }
)

_ALLOWED_RULE_KEYS: frozenset[str] = frozenset(
    {
        "rule_id",
        "tool_name",
        "effect",
        "arg_equals",
        "programs",
        "allow_when_tainted",
        "description",
        "mcp_server",
        "max_taint_level",
    }
)

_ALLOWED_CAPABILITY_KEYS: frozenset[str] = frozenset(
    {
        "path_read_args",
        "optional_path_read_args",
        "path_read_list_args",
        "path_write_args",
        "url_read_args",
        "url_args",
        "shell_argv_arg",
        "pure",
        "allowed_arg_names",
        "arg_regex_rules",
        "arg_deny_regex_rules",
        "max_arg_regex_chars",
    }
)


class PolicyLoadError(ValueError):
    """Raised when a policy file is missing, unreadable, or fails strict schema validation."""


def _require_str_list(data: Mapping[str, Any], key: str) -> tuple[str, ...]:
    value = data[key]
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise PolicyLoadError(f"Policy field '{key}' must be a list of non-empty strings.")
    return tuple(item.strip() for item in value)


def _require_str_map(data: Mapping[str, Any], key: str) -> dict[str, str]:
    raw = data[key]
    if not isinstance(raw, Mapping):
        raise PolicyLoadError(f"Policy field '{key}' must be a mapping of non-empty string -> string.")
    result: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip():
            raise PolicyLoadError(f"Every entry in '{key}' must map a non-empty string to a non-empty string.")
        result[k.strip()] = v.strip()
    return result


def _require_threshold(data: Mapping[str, Any], key: str, default: float) -> float:
    if key not in data:
        return default
    value = data[key]
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise PolicyLoadError(f"Policy field '{key}' must be a number between 0.0 and 1.0.")
    score = float(value)
    if not 0.0 <= score <= 1.0:
        raise PolicyLoadError(f"Policy field '{key}' must be between 0.0 and 1.0.")
    return score


def _parse_risk_tiers(raw: Any) -> dict[str, RiskTier]:
    if not isinstance(raw, Mapping):
        raise PolicyLoadError(
            "Policy field 'tool_risk_tiers' must map a local tool name or \"<mcp_server>/<tool>\" to low|medium|high."
        )
    tiers = dict(DEFAULT_TOOL_RISK_TIERS)
    for tool_name, tier_raw in raw.items():
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise PolicyLoadError("Every key in 'tool_risk_tiers' must be a non-empty string.")
        if not isinstance(tier_raw, str):
            raise PolicyLoadError(f"Risk tier for '{tool_name}' must be a string ('low', 'medium', or 'high').")
        try:
            tiers[tool_name.strip()] = RiskTier(tier_raw.strip().lower())
        except ValueError as exc:
            raise PolicyLoadError(
                f"Invalid risk tier '{tier_raw}' for tool '{tool_name}'; expected low, medium, or high."
            ) from exc
    return tiers


def _parse_tool_capabilities(raw: Any) -> dict[str, ToolCapability]:
    if not isinstance(raw, Mapping):
        raise PolicyLoadError("Policy field 'tool_capabilities' must be a mapping of tool key -> capability table.")
    caps: dict[str, ToolCapability] = {}
    for tool_id, entry in raw.items():
        if not isinstance(tool_id, str) or not tool_id.strip():
            raise PolicyLoadError("Every key in 'tool_capabilities' must be a non-empty string.")
        if not isinstance(entry, Mapping):
            raise PolicyLoadError(f"tool_capabilities['{tool_id}'] must be a table/object.")
        unknown = set(entry) - _ALLOWED_CAPABILITY_KEYS
        if unknown:
            raise PolicyLoadError(f"tool_capabilities['{tool_id}'] contains unknown key(s): {sorted(unknown)}")

        def opt_str_tuple(field_name: str, _entry: Mapping[str, Any] = entry) -> tuple[str, ...]:
            return _require_str_list(_entry, field_name) if field_name in _entry else ()

        shell_argv_arg = entry.get("shell_argv_arg")
        if shell_argv_arg is not None and (not isinstance(shell_argv_arg, str) or not shell_argv_arg.strip()):
            raise PolicyLoadError(f"tool_capabilities['{tool_id}'].shell_argv_arg must be a non-empty string.")

        pure = entry.get("pure", False)
        if not isinstance(pure, bool):
            raise PolicyLoadError(f"tool_capabilities['{tool_id}'].pure must be a boolean.")

        allowed_arg_names = _require_str_list(entry, "allowed_arg_names") if "allowed_arg_names" in entry else None

        def opt_regex_map(
            field_name: str,
            _entry: Mapping[str, Any] = entry,
            _tool_id: str = tool_id,
        ) -> dict[str, str]:
            if field_name not in _entry:
                return {}
            raw_map = _entry[field_name]
            if not isinstance(raw_map, Mapping):
                raise PolicyLoadError(
                    f"tool_capabilities['{_tool_id}'].{field_name} must map non-empty arg names to regex strings."
                )
            out: dict[str, str] = {}
            for k, v in raw_map.items():
                if not isinstance(k, str) or not k.strip() or not isinstance(v, str):
                    raise PolicyLoadError(
                        f"tool_capabilities['{_tool_id}'].{field_name} entries must map non-empty arg names to strings."
                    )
                out[k.strip()] = v
            return out

        max_arg_regex_chars = entry.get("max_arg_regex_chars", DEFAULT_MAX_ARG_REGEX_CHARS)
        if isinstance(max_arg_regex_chars, bool) or not isinstance(max_arg_regex_chars, int) or max_arg_regex_chars < 1:
            raise PolicyLoadError(f"tool_capabilities['{tool_id}'].max_arg_regex_chars must be a positive integer.")

        try:
            caps[tool_id.strip()] = ToolCapability(
                path_read_args=opt_str_tuple("path_read_args"),
                optional_path_read_args=opt_str_tuple("optional_path_read_args"),
                path_read_list_args=opt_str_tuple("path_read_list_args"),
                path_write_args=opt_str_tuple("path_write_args"),
                url_read_args=opt_str_tuple("url_read_args"),
                url_args=opt_str_tuple("url_args"),
                shell_argv_arg=shell_argv_arg.strip() if isinstance(shell_argv_arg, str) else None,
                pure=pure,
                allowed_arg_names=allowed_arg_names,
                arg_regex_rules=opt_regex_map("arg_regex_rules"),
                arg_deny_regex_rules=opt_regex_map("arg_deny_regex_rules"),
                max_arg_regex_chars=max_arg_regex_chars,
            )
        except ValueError as exc:
            raise PolicyLoadError(f"tool_capabilities['{tool_id}']: {exc}") from exc
    return caps


def _parse_per_tool_pins(raw: Any) -> dict[str, dict[str, str]]:
    if not isinstance(raw, Mapping):
        raise PolicyLoadError("Policy field 'pinned_per_tool_hashes' must be a mapping of server -> {tool -> digest}.")
    parsed: dict[str, dict[str, str]] = {}
    for srv, tool_map in raw.items():
        if not isinstance(srv, str) or not srv.strip():
            raise PolicyLoadError("Every server key in 'pinned_per_tool_hashes' must be a non-empty string.")
        if not isinstance(tool_map, Mapping) or not tool_map:
            raise PolicyLoadError(f"pinned_per_tool_hashes['{srv}'] must be a non-empty mapping.")
        pins: dict[str, str] = {}
        for tool_name, digest in tool_map.items():
            if (
                not isinstance(tool_name, str)
                or not tool_name.strip()
                or not isinstance(digest, str)
                or not digest.strip()
            ):
                raise PolicyLoadError(
                    f"Every entry in pinned_per_tool_hashes['{srv}'] must map a non-empty tool name to a digest."
                )
            pins[tool_name.strip()] = digest.strip().lower()
        parsed[srv.strip()] = pins
    return parsed


def _parse_scoped_rules(raw: Any) -> tuple[ScopedRule, ...]:
    if not isinstance(raw, list):
        raise PolicyLoadError("Policy field 'scoped_rules' must be a list of rule tables.")

    rules: list[ScopedRule] = []
    seen_ids: set[str] = set()

    for idx, entry in enumerate(raw):
        if not isinstance(entry, Mapping):
            raise PolicyLoadError(f"scoped_rules[{idx}] must be a table/object.")

        unknown = set(entry) - _ALLOWED_RULE_KEYS
        if unknown:
            raise PolicyLoadError(f"scoped_rules[{idx}] contains unknown key(s): {sorted(unknown)}")

        rule_id = entry.get("rule_id")
        tool_name = entry.get("tool_name")
        effect_raw = entry.get("effect")

        if not isinstance(rule_id, str) or not rule_id.strip():
            raise PolicyLoadError(f"scoped_rules[{idx}] requires a non-empty string 'rule_id'.")
        rule_id = rule_id.strip()
        if rule_id in seen_ids:
            raise PolicyLoadError(f"Duplicate rule_id '{rule_id}' in scoped_rules.")
        seen_ids.add(rule_id)

        if not isinstance(tool_name, str) or not tool_name.strip():
            raise PolicyLoadError(f"Rule '{rule_id}' requires a non-empty string 'tool_name'.")

        if not isinstance(effect_raw, str):
            raise PolicyLoadError(f"Rule '{rule_id}' requires string 'effect' (allow, require_approval, or deny).")
        try:
            effect = Decision(effect_raw.strip().lower())
        except ValueError as exc:
            raise PolicyLoadError(
                f"Rule '{rule_id}' has invalid effect '{effect_raw}'; expected allow, require_approval, or deny."
            ) from exc

        arg_equals_raw = entry.get("arg_equals", {})
        if not isinstance(arg_equals_raw, Mapping):
            raise PolicyLoadError(f"Rule '{rule_id}' field 'arg_equals' must be a table/object.")
        arg_equals: dict[str, tuple[Any, ...]] = {}
        for arg_key, allowed_values in arg_equals_raw.items():
            if not isinstance(arg_key, str) or not arg_key.strip():
                raise PolicyLoadError(f"Rule '{rule_id}' has an empty key in 'arg_equals'.")
            if not isinstance(allowed_values, list) or not allowed_values:
                raise PolicyLoadError(
                    f"Rule '{rule_id}' arg_equals['{arg_key}'] must be a non-empty list of exact allowed values."
                )
            arg_equals[arg_key] = tuple(allowed_values)

        programs_raw = entry.get("programs", [])
        if not isinstance(programs_raw, list) or not all(isinstance(p, str) and p.strip() for p in programs_raw):
            raise PolicyLoadError(f"Rule '{rule_id}' field 'programs' must be a list of non-empty strings.")
        programs = frozenset(p.strip().lower() for p in programs_raw)

        allow_when_tainted = entry.get("allow_when_tainted", False)
        if not isinstance(allow_when_tainted, bool):
            raise PolicyLoadError(f"Rule '{rule_id}' field 'allow_when_tainted' must be a boolean.")

        description = entry.get("description", "")
        if not isinstance(description, str):
            raise PolicyLoadError(f"Rule '{rule_id}' field 'description' must be a string.")

        mcp_server = entry.get("mcp_server")
        if mcp_server is not None and (not isinstance(mcp_server, str) or not mcp_server.strip()):
            raise PolicyLoadError(f"Rule '{rule_id}' field 'mcp_server' must be a non-empty string.")

        max_taint_raw = entry.get("max_taint_level")
        max_taint_level: TaintLevel | None = None
        if max_taint_raw is not None:
            if not isinstance(max_taint_raw, str):
                raise PolicyLoadError(
                    f"Rule '{rule_id}' field 'max_taint_level' must be clean, workspace, or external."
                )
            try:
                max_taint_level = TaintLevel(max_taint_raw.strip().lower())
            except ValueError as exc:
                raise PolicyLoadError(
                    f"Rule '{rule_id}' field 'max_taint_level' must be clean, workspace, or external."
                ) from exc

        try:
            rules.append(
                ScopedRule(
                    rule_id=rule_id,
                    tool_name=tool_name.strip(),
                    effect=effect,
                    arg_equals=arg_equals,
                    programs=programs,
                    allow_when_tainted=allow_when_tainted,
                    description=description,
                    mcp_server=mcp_server.strip() if mcp_server else None,
                    max_taint_level=max_taint_level,
                )
            )
        except (TypeError, ValueError) as exc:
            raise PolicyLoadError(str(exc)) from exc

    return tuple(rules)


def parse_policy_dict(data: Mapping[str, Any]) -> PolicyConfig:
    """Strictly validate a parsed policy mapping and build a PolicyConfig."""
    if not isinstance(data, Mapping):
        raise PolicyLoadError("Policy root must be a table/object.")

    unknown = set(data) - _ALLOWED_TOP_LEVEL_KEYS
    if unknown:
        raise PolicyLoadError(f"Policy contains unknown top-level key(s): {sorted(unknown)}")

    if "schema_version" in data and data["schema_version"] != 1:
        raise PolicyLoadError(f"Unsupported policy schema_version '{data['schema_version']}'; expected 1.")

    allowed_mcp_servers: frozenset[str] | None = None
    if "allowed_mcp_servers" in data:
        allowed_mcp_servers = frozenset(_require_str_list(data, "allowed_mcp_servers"))

    trusted_mcp_servers = (
        frozenset(_require_str_list(data, "trusted_mcp_servers")) if "trusted_mcp_servers" in data else frozenset()
    )
    workspace_mcp_servers = (
        frozenset(_require_str_list(data, "workspace_mcp_servers")) if "workspace_mcp_servers" in data else frozenset()
    )
    allow_workspace_tainted_doc_writes = data.get("allow_workspace_tainted_doc_writes", True)
    if not isinstance(allow_workspace_tainted_doc_writes, bool):
        raise PolicyLoadError("Policy field 'allow_workspace_tainted_doc_writes' must be a boolean.")

    untrusted_content_tools = (
        frozenset(_require_str_list(data, "untrusted_content_tools"))
        if "untrusted_content_tools" in data
        else DEFAULT_UNTRUSTED_CONTENT_TOOLS
    )

    allowed_egress_domains = (
        frozenset(_require_str_list(data, "allowed_egress_domains"))
        if "allowed_egress_domains" in data
        else frozenset()
    )
    egress_unknown_domain_require_approval = data.get("egress_unknown_domain_require_approval", False)
    if not isinstance(egress_unknown_domain_require_approval, bool):
        raise PolicyLoadError("Policy field 'egress_unknown_domain_require_approval' must be a boolean.")

    protected_paths = _require_str_list(data, "protected_paths") if "protected_paths" in data else ()
    tool_risk_tiers = (
        _parse_risk_tiers(data["tool_risk_tiers"]) if "tool_risk_tiers" in data else dict(DEFAULT_TOOL_RISK_TIERS)
    )
    tool_capabilities = _parse_tool_capabilities(data["tool_capabilities"]) if "tool_capabilities" in data else {}
    server_presets = _require_str_map(data, "server_presets") if "server_presets" in data else {}
    pinned_tool_hashes = (
        {k: v.lower() for k, v in _require_str_map(data, "pinned_tool_hashes").items()}
        if "pinned_tool_hashes" in data
        else {}
    )
    pinned_per_tool_hashes = (
        _parse_per_tool_pins(data["pinned_per_tool_hashes"]) if "pinned_per_tool_hashes" in data else {}
    )
    unpinned_policy_raw = data.get("unpinned_tool_policy", "filter")
    if not isinstance(unpinned_policy_raw, str) or unpinned_policy_raw.strip().lower() not in ("deny", "filter"):
        raise PolicyLoadError("Policy field 'unpinned_tool_policy' must be 'deny' or 'filter'.")
    unpinned_tool_policy: Literal["deny", "filter"] = (
        "deny" if unpinned_policy_raw.strip().lower() == "deny" else "filter"
    )
    scoped_rules = _parse_scoped_rules(data["scoped_rules"]) if "scoped_rules" in data else ()

    escalate = _require_threshold(data, "injection_escalate_threshold", 0.70)
    deny = _require_threshold(data, "injection_deny_threshold", 0.90)
    if escalate > deny:
        raise PolicyLoadError(
            f"injection_escalate_threshold ({escalate}) cannot exceed injection_deny_threshold ({deny})."
        )

    deny_on_dlp_secret = data.get("deny_on_dlp_secret", True)
    if not isinstance(deny_on_dlp_secret, bool):
        raise PolicyLoadError("Policy field 'deny_on_dlp_secret' must be a boolean.")

    pinned_instructions_hashes = (
        {k: v.lower() for k, v in _require_str_map(data, "pinned_instructions_hashes").items()}
        if "pinned_instructions_hashes" in data
        else {}
    )

    max_tool_calls_per_session: int | None = None
    if "max_tool_calls_per_session" in data:
        raw_total = data["max_tool_calls_per_session"]
        if isinstance(raw_total, bool) or not isinstance(raw_total, int) or raw_total < 1:
            raise PolicyLoadError("Policy field 'max_tool_calls_per_session' must be a positive integer.")
        max_tool_calls_per_session = raw_total

    max_calls_per_tool: dict[str, int] = {}
    if "max_calls_per_tool" in data:
        raw_tool_budgets = data["max_calls_per_tool"]
        if not isinstance(raw_tool_budgets, Mapping):
            raise PolicyLoadError("Policy field 'max_calls_per_tool' must map tool keys to positive integers.")
        for k, v in raw_tool_budgets.items():
            if not isinstance(k, str) or not k.strip() or isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise PolicyLoadError(
                    "Policy field 'max_calls_per_tool' entries must map non-empty tool keys to positive integers."
                )
            max_calls_per_tool[k.strip()] = v

    burst_window_seconds: float | None = None
    if "burst_window_seconds" in data:
        raw_bws = data["burst_window_seconds"]
        if isinstance(raw_bws, bool) or not isinstance(raw_bws, int | float) or raw_bws <= 0.0:
            raise PolicyLoadError("Policy field 'burst_window_seconds' must be a finite positive number.")
        burst_window_seconds = float(raw_bws)

    max_calls_per_burst_window: int | None = None
    if "max_calls_per_burst_window" in data:
        raw_bwc = data["max_calls_per_burst_window"]
        if isinstance(raw_bwc, bool) or not isinstance(raw_bwc, int) or raw_bwc < 1:
            raise PolicyLoadError("Policy field 'max_calls_per_burst_window' must be a positive integer.")
        max_calls_per_burst_window = raw_bwc

    try:
        return PolicyConfig(
            tool_risk_tiers=tool_risk_tiers,
            tool_capabilities=tool_capabilities,
            server_presets=server_presets,
            pinned_tool_hashes=pinned_tool_hashes,
            pinned_per_tool_hashes=pinned_per_tool_hashes,
            pinned_instructions_hashes=pinned_instructions_hashes,
            unpinned_tool_policy=unpinned_tool_policy,
            allowed_mcp_servers=allowed_mcp_servers,
            trusted_mcp_servers=trusted_mcp_servers,
            workspace_mcp_servers=workspace_mcp_servers,
            allow_workspace_tainted_doc_writes=allow_workspace_tainted_doc_writes,
            untrusted_content_tools=untrusted_content_tools,
            allowed_egress_domains=allowed_egress_domains,
            egress_unknown_domain_require_approval=egress_unknown_domain_require_approval,
            protected_paths=protected_paths,
            scoped_rules=scoped_rules,
            injection_escalate_threshold=escalate,
            injection_deny_threshold=deny,
            deny_on_dlp_secret=deny_on_dlp_secret,
            max_tool_calls_per_session=max_tool_calls_per_session,
            max_calls_per_tool=max_calls_per_tool,
            burst_window_seconds=burst_window_seconds,
            max_calls_per_burst_window=max_calls_per_burst_window,
        )
    except ValueError as exc:
        raise PolicyLoadError(str(exc)) from exc


def load_policy_file(path: Path) -> PolicyConfig:
    """Load and strictly validate a TOML (.toml) or JSON (.json) policy file."""
    if not path.exists() or not path.is_file():
        raise PolicyLoadError(f"Policy file does not exist: {path}")

    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_POLICY_BYTES:
        raise PolicyLoadError(f"Policy file exceeds maximum allowed size ({MAX_POLICY_BYTES} bytes).")

    suffix = path.suffix.lower()
    try:
        if suffix == ".toml":
            parsed = tomllib.loads(raw_bytes.decode("utf-8"))
        elif suffix == ".json":
            # TOML already rejects duplicate keys; the strict JSON parser gives .json policies the same guarantee
            # (plus no NaN/Infinity and bounded nesting) instead of letting the last duplicate silently win.
            parsed = strict_json_loads(raw_bytes)
        else:
            raise PolicyLoadError(f"Unsupported policy file extension '{suffix}'; use .toml or .json.")
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, json.JSONDecodeError, StrictJsonError) as exc:
        raise PolicyLoadError(f"Failed to parse policy file '{path.name}': {exc}") from exc

    return parse_policy_dict(parsed)
