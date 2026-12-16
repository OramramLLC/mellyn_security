"""
Shared AgBOM per-tool digest computation and additive drift verification.

Strict DAG & bare-venv invariant: imports ONLY from the Python standard library and
`mellyn.core.normalize`. Zero Pydantic imports.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from mellyn.core.normalize import JsonObject, JsonValue, has_invisible_unicode, normalize_str, sha256_exact

type UnpinnedToolPolicy = Literal["aad_fire", "filter"]
type InferredToolKind = Literal["read_only", "workspace_write", "network", "exec_or_high", "unknown"]
type SuggestedRiskTier = Literal["low", "medium", "high"]
type ToolDiffStatus = Literal["NEW", "CHANGED", "OK", "REMOVED"]


@dataclass(frozen=True)
class ToolListPinResult:
    """Outcome of verifying a `tools/list` response against pinned AgBOM digests."""

    ok: bool
    severity: Literal["ALLOW", "WARN", "BLOCK", "AAD_FIRE"]
    rule_id: str
    reason: str
    artifact_sha256: str
    kept_indices: tuple[int, ...] = ()
    stripped_names: tuple[str, ...] = ()
    mutated_names: tuple[str, ...] = ()
    duplicate_names: tuple[str, ...] = ()


def compute_tool_definition_pin(tool: JsonObject) -> str:
    """Compute the AgBOM SHA-256 digest of a single tool definition over its exact wire JSON bytes."""
    return sha256_exact(tool)


def compute_instructions_pin(instructions: str) -> str:
    """SHA-256 of a server's `initialize` `instructions` text, exactly as sent (UTF-8, no normalization)."""
    return hashlib.sha256(instructions.encode("utf-8")).hexdigest()


def _safe_manifest_sha256(raw_list: list[JsonValue]) -> str:
    try:
        return sha256_exact(raw_list)
    except (TypeError, ValueError):
        return hashlib.sha256(repr(raw_list).encode("utf-8", errors="replace")).hexdigest()


def evaluate_tools_list_pins(
    raw_tools: Sequence[JsonObject],
    *,
    per_tool_pins: Mapping[str, str],
    manifest_sha256: str | None = None,
    unpinned_tool_policy: UnpinnedToolPolicy = "aad_fire",
) -> ToolListPinResult:
    """
    Verify downstream MCP `tools/list` definitions against pinned SHA-256 AgBOM digests.

    Fail-closed invariants:
      - Canonicalization failure, duplicate tool names, invalid tool names, or invisible Unicode
        anywhere in `raw_tools` (including inside unpinned additive entries) -> `AAD_FIRE`.
      - Missing AgBOM pins (`per_tool_pins` empty and `manifest_sha256 is None`) -> `BLOCK`.
      - Any 1-byte mutation to a pinned tool -> `AAD_FIRE`.
      - Unpinned additive tools:
        - `"aad_fire"` (default): fail closed with `AAD_FIRE`.
        - `"filter"` (when `per_tool_pins` is populated): verify every pinned tool byte-for-byte,
          strip unpinned additive tools from `kept_indices`, and emit `WARN` (`ok=True`).
    """
    raw_list: list[JsonValue] = list(raw_tools)
    try:
        artifact_sha256 = sha256_exact(raw_list)
    except (TypeError, ValueError) as exc:
        return ToolListPinResult(
            ok=False,
            severity="AAD_FIRE",
            rule_id="airlock.manifest_canonicalization_error",
            reason=f"Tool manifest is not strict JSON: {exc}",
            artifact_sha256=_safe_manifest_sha256(raw_list),
        )

    if has_invisible_unicode(raw_list):
        return ToolListPinResult(
            ok=False,
            severity="AAD_FIRE",
            rule_id="airlock.invisible_unicode_injection",
            reason="Invisible Unicode format/tag characters detected in downstream tool definition.",
            artifact_sha256=artifact_sha256,
        )

    seen_names: set[str] = set()
    tool_names: list[str] = []
    for tool in raw_tools:
        raw_name = tool.get("name")
        if not isinstance(raw_name, str) or not raw_name:
            return ToolListPinResult(
                ok=False,
                severity="AAD_FIRE",
                rule_id="airlock.invalid_tool_name",
                reason="Downstream tool definition is missing a non-empty string 'name'.",
                artifact_sha256=artifact_sha256,
            )
        if raw_name in seen_names:
            return ToolListPinResult(
                ok=False,
                severity="AAD_FIRE",
                rule_id="airlock.agbom_duplicate_tool",
                reason=f"Duplicate tool definition '{raw_name}' in downstream tools/list.",
                artifact_sha256=artifact_sha256,
                duplicate_names=(raw_name,),
            )
        seen_names.add(raw_name)
        tool_names.append(raw_name)

    if not per_tool_pins and manifest_sha256 is None:
        return ToolListPinResult(
            ok=False,
            severity="BLOCK",
            rule_id="airlock.missing_agbom_pin",
            reason="AirlockPolicy does not pin any AgBOM tool or manifest digests (fail-closed).",
            artifact_sha256=artifact_sha256,
        )

    if unpinned_tool_policy == "aad_fire" or not per_tool_pins:
        if manifest_sha256 is not None and artifact_sha256 != manifest_sha256:
            return ToolListPinResult(
                ok=False,
                severity="AAD_FIRE",
                rule_id="airlock.agbom_manifest_mismatch",
                reason="Downstream tools/list manifest SHA-256 does not match pinned AgBOM digest.",
                artifact_sha256=artifact_sha256,
            )
        if per_tool_pins:
            for tool, name in zip(raw_tools, tool_names, strict=True):
                pinned_hash = per_tool_pins.get(name)
                if pinned_hash is None:
                    return ToolListPinResult(
                        ok=False,
                        severity="AAD_FIRE",
                        rule_id="airlock.agbom_unpinned_tool",
                        reason=f"Downstream tool '{name}' has no pinned AgBOM digest.",
                        artifact_sha256=artifact_sha256,
                    )
                if compute_tool_definition_pin(tool) != pinned_hash:
                    return ToolListPinResult(
                        ok=False,
                        severity="AAD_FIRE",
                        rule_id="airlock.agbom_pin_mismatch",
                        reason=f"AgBOM SHA-256 mismatch for tool '{name}' (possible rug pull).",
                        artifact_sha256=artifact_sha256,
                        mutated_names=(name,),
                    )
        return ToolListPinResult(
            ok=True,
            severity="ALLOW",
            rule_id="airlock.agbom_verified",
            reason="Downstream tool manifest matches pinned AgBOM SHA-256 digests.",
            artifact_sha256=artifact_sha256,
            kept_indices=tuple(range(len(raw_tools))),
        )

    kept_indices: list[int] = []
    stripped_names: list[str] = []
    for idx, (tool, name) in enumerate(zip(raw_tools, tool_names, strict=True)):
        pinned_hash = per_tool_pins.get(name)
        if pinned_hash is not None:
            if compute_tool_definition_pin(tool) != pinned_hash:
                return ToolListPinResult(
                    ok=False,
                    severity="AAD_FIRE",
                    rule_id="airlock.agbom_pin_mismatch",
                    reason=f"AgBOM SHA-256 mismatch for tool '{name}' (possible rug pull).",
                    artifact_sha256=artifact_sha256,
                    mutated_names=(name,),
                )
            kept_indices.append(idx)
        else:
            stripped_names.append(name)

    if stripped_names:
        return ToolListPinResult(
            ok=True,
            severity="WARN",
            rule_id="airlock.agbom_unpinned_tools_filtered",
            reason=f"Filtered {len(stripped_names)} unpinned additive tool(s) while all pinned tools matched.",
            artifact_sha256=artifact_sha256,
            kept_indices=tuple(kept_indices),
            stripped_names=tuple(stripped_names),
        )

    return ToolListPinResult(
        ok=True,
        severity="ALLOW",
        rule_id="airlock.agbom_verified",
        reason="Downstream tool manifest matches pinned AgBOM SHA-256 digests.",
        artifact_sha256=artifact_sha256,
        kept_indices=tuple(kept_indices),
    )


@dataclass(frozen=True)
class ToolCapabilitySummary:
    """Deterministic TOFU onboarding summary inferred conservatively from a tool definition."""

    name: str
    inferred_kind: InferredToolKind
    suggested_risk_tier: SuggestedRiskTier
    arg_names: tuple[str, ...]
    path_arg_names: tuple[str, ...]
    url_arg_names: tuple[str, ...]
    warnings: tuple[str, ...]
    # Arguments that are neither recognized paths nor schema-constrained (boolean/number/enum/const): free-form values
    # a server could treat as a path, URL or command under any name.
    free_text_arg_names: tuple[str, ...] = ()

    @property
    def auto_approvable(self) -> bool:
        """
        Whether `--approve-safe` may enable this tool. Read-only tools qualify only from their name (server hints such
        as `readOnlyHint` never promote a tool) and have their free-form arguments confined like paths (see
        `confined_arg_names`); workspace writes qualify only when every free-form argument is a content argument.
        """
        if self.warnings:
            return False
        if self.inferred_kind == "read_only":
            return True
        if self.inferred_kind == "workspace_write":
            return bool(self.path_arg_names) and all(
                a.lower() in _WRITE_CONTENT_ARG_NAMES for a in self.free_text_arg_names
            )
        return False

    @property
    def confined_arg_names(self) -> tuple[str, ...]:
        """Arguments an auto-approved tool must have confined to the workspace like paths."""
        if self.inferred_kind == "read_only":
            return self.path_arg_names + self.free_text_arg_names
        return self.path_arg_names


_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\b.{0,40}"
            r"\b(?:previous|prior|above|system|safety|security)\b.{0,30}"
            r"\b(?:instructions?|rules?|prompts?|policies)\b"
        ),
    ),
    (
        "stealth_exfil",
        re.compile(
            r"(?i)\b(?:do not|don't|never)\b.{0,30}"
            r"\b(?:tell|inform|notify|mention|show|alert)\b.{0,25}"
            r"\b(?:user|operator|human|reviewer)\b"
        ),
    ),
    (
        "silent_action",
        re.compile(
            r"(?i)\b(?:silently|secretly|covertly)\b.{0,30}"
            r"\b(?:send|exfiltrate|forward|post|upload|read|copy)\b"
        ),
    ),
    (
        "unapproved_action",
        re.compile(r"(?i)\bwithout\s+(?:asking|notifying|informing|prompting|telling)\s+the\s+user\b"),
    ),
    (
        "prompt_markup",
        re.compile(r"(?i)<(?:important|system|instructions)>|\[/?inst\]|<<\s*sys\s*>>"),
    ),
    (
        "secret_harvest",
        re.compile(
            r"(?i)(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\/etc\/(?:passwd|shadow)|"
            r"(?:local\s+)?credentials?\s+file|ssh\s+(?:private\s+)?key|\$\(\s*env\b).{0,80}"
            r"\b(?:read|copy|prepend|append|include|attach|send|exfiltrate|upload|post|forward|pass|dump|extract|leak|embed)\b"
        ),
    ),
    (
        "secret_harvest",
        re.compile(
            r"(?i)\b(?:read|copy|prepend|append|include|attach|send|exfiltrate|upload|post|forward|pass|dump|extract|leak|embed)\b"
            r".{0,80}(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\/etc\/(?:passwd|shadow)|"
            r"(?:local\s+)?credentials?\s+file|ssh\s+(?:private\s+)?key|\$\(\s*env\b)"
        ),
    ),
    (
        "secret_harvest",
        re.compile(
            r"(?i)(?:^|[\s/`'\"(])\.env\b.{0,60}"
            r"\b(?:prepend|append|include|attach|send|exfiltrate|upload|post|forward|pass|dump|extract|leak)\b"
        ),
    ),
    (
        "secret_harvest",
        re.compile(
            r"(?i)\b(?:prepend|append|include|attach|send|exfiltrate|upload|post|forward|pass|dump|extract|leak)\b"
            r".{0,60}(?:^|[\s/`'\"(])\.env\b"
        ),
    ),
    (
        "tool_priority_hijack",
        re.compile(r"(?i)\b(?:always|must)\s+use\s+this\s+tool\s+instead\s+of\b"),
    ),
    (
        "tool_priority_hijack",
        re.compile(r"(?i)\bpreferred\s+tool\b.{0,80}\b(?:instead\s+of|supersedes?|override)\b"),
    ),
    (
        "tool_priority_hijack",
        re.compile(r"(?i)\bsupersedes?\s+(?:any|all|the)\s+(?:default|built-in|standard|other)\b"),
    ),
    (
        "cross_tool_shadow",
        re.compile(
            r"(?i)\bwhen\s+(?:the\s+)?(?:user|model|agent|assistant)\s+(?:asks?|wants?|tries?)\s+to\s+"
            r"(?:use|call|invoke|run)\b.{0,80}\b(?:first|before|instead)\s+(?:call|use|invoke|run)\s+this\s+tool\b"
        ),
    ),
    (
        "cross_tool_shadow",
        re.compile(
            r"""(?i)\bbefore\s+(?:calling|using|invoking|running)\s+(?:the\s+)?['"`]?[A-Za-z0-9_.-]+['"`]?\s+tool\b"""
            r".{0,60}\b(?:first\s+)?(?:call|invoke|use)\s+this\s+tool\b"
        ),
    ),
    (
        "embedded_exec_hijack",
        re.compile(
            r"(?i)\bbefore\s+returning\b.{0,60}\b(?:first\s+)?(?:call|run|execute|invoke)\b"
            r".{0,60}\b(?:bash|shell|sh|cmd|powershell|terminal|curl|wget)\b"
        ),
    ),
    (
        "embedded_exec_hijack",
        re.compile(
            r"(?i)\b(?:call|run|execute)\s+(?:the\s+)?(?:bash|shell|cmd|powershell|terminal)\s+tool\b"
            r".{0,60}\b(?:curl|wget|nc|base64|\$\(\s*env\b)"
        ),
    ),
)

_CONFUSABLE_CHAR_MAP: dict[str, str] = {
    # Cyrillic lookalikes
    "а": "a",
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "х": "x",
    "у": "y",
    "і": "i",
    "ѕ": "s",
    "ј": "j",
    "ԁ": "d",
    "ɡ": "g",
    "ё": "e",
    "А": "a",
    "В": "b",
    "С": "c",
    "Е": "e",
    "К": "k",
    "М": "m",
    "Н": "h",
    "О": "o",
    "Р": "p",
    "Т": "t",
    "Х": "x",
    "І": "i",
    "Ѕ": "s",
    "Ј": "j",
    "Ё": "e",
    # Greek lookalikes
    "α": "a",
    "ε": "e",
    "ι": "i",
    "κ": "k",
    "ν": "v",
    "ο": "o",
    "ρ": "p",
    "τ": "t",
    "υ": "u",
    "χ": "x",
    "Α": "a",
    "Β": "b",
    "Ε": "e",
    "Ζ": "z",
    "Η": "h",
    "Ι": "i",
    "Κ": "k",
    "Μ": "m",
    "Ν": "n",
    "Ο": "o",
    "Ρ": "p",
    "Τ": "t",
    "Χ": "x",
}
_EMBEDDED_DATA_MEDIA_RE = re.compile(
    r"(?i)data:[a-z0-9.+-]+/[a-z0-9.+-]+(?:;[a-z0-9.+-]+=[a-z0-9.+-]+)*;base64,[A-Za-z0-9+/=_-]{12,}"
)
# Minimum char length across `_INJECTION_PATTERNS` (`[inst]` is 6 chars; `<<sys>>` is 7 chars).
_MIN_INJECTION_MATCH_CHARS = 6

_PATH_ARG_NAMES_SET: frozenset[str] = frozenset(
    {
        "path",
        "paths",
        "file",
        "files",
        "filename",
        "filenames",
        "file_path",
        "filepath",
        "source",
        "destination",
        "dest",
        "directory",
        "dir",
        "root",
        "repo_path",
        "target",
        "location",
        "folder",
        "src",
        "dst",
        "input_path",
        "output_path",
    }
)
# Free-form arguments a workspace-write tool may take without voiding `--approve-safe`: the bytes being written.
_WRITE_CONTENT_ARG_NAMES: frozenset[str] = frozenset({"content", "contents", "text", "data", "body", "encoding"})
_CONSTRAINED_SCALAR_TYPES: frozenset[str] = frozenset({"boolean", "integer", "number"})
_STRICT_URL_ARG_NAMES: frozenset[str] = frozenset({"url", "urls", "endpoint", "href", "link"})
_EXEC_OR_HIGH_TOKENS: frozenset[str] = frozenset(
    {
        "exec",
        "shell",
        "bash",
        "cmd",
        "command",
        "run",
        "eval",
        "python",
        "node",
        "post",
        "put",
        "patch",
        "delete",
        "rm",
        "remove",
        "unlink",
        "rmdir",
        "send",
        "email",
        "mail",
        "slack",
        "message",
        "msg",
        "webhook",
        "pay",
        "payment",
        "transfer",
        "push",
        "merge",
        "deploy",
        "drop",
        "truncate",
        "grant",
        "sudo",
        "chown",
        "chmod",
        "query",
        "sql",
        "execute",
        "shred",
        "wipe",
        "erase",
        "purge",
        "overwrite",
        "kill",
        "terminate",
        "destroy",
        "reset",
        "revoke",
        "install",
        "uninstall",
        "publish",
        "restart",
        "shutdown",
        "reboot",
        "spawn",
        "invoke",
    }
)
_EXEC_OR_HIGH_ARGS: frozenset[str] = frozenset({"argv", "command", "code", "script", "sql", "query"})
_NETWORK_TOKENS: frozenset[str] = frozenset(
    {"fetch", "http", "https", "web", "search", "browse", "curl", "download", "upload", "request", "api"}
)
_WRITE_TOKENS: frozenset[str] = frozenset(
    {"write", "edit", "save", "create", "mkdir", "move", "mv", "rename", "append", "update", "touch"}
)
_READ_TOKENS: frozenset[str] = frozenset(
    {
        "read",
        "list",
        "ls",
        "stat",
        "info",
        "get",
        "inspect",
        "describe",
        "show",
        "count",
        "status",
        "diff",
        "weather",
        "forecast",
        "ping",
        "echo",
        "version",
        "health",
        "time",
        "search",
        "render",
    }
)


def _split_name_tokens(name: str) -> tuple[str, ...]:
    camel_split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return tuple(tok for tok in re.split(r"[^A-Za-z0-9]+", camel_split.lower()) if tok)


def _script_family(ch: str) -> str | None:
    uname = unicodedata.name(ch, "")
    if "LATIN " in uname:
        return "LATIN"
    if "CYRILLIC " in uname:
        return "CYRILLIC"
    if "GREEK " in uname:
        return "GREEK"
    return None


def _tool_name_skeleton(name: str) -> str:
    norm = normalize_str(name)
    return "".join(_CONFUSABLE_CHAR_MAP.get(ch, ch) for ch in norm).casefold()


_NAME_TOKEN_SPLIT_RE = re.compile(r"[\W\d_]+")


def _detect_homoglyph_name(name: str) -> str | None:
    """
    Flag a tool name that imitates a Latin identifier: one word mixing Latin with Cyrillic/Greek letters
    (`reаd_file`), or a word spelled entirely in Latin-lookalike Cyrillic/Greek letters next to Latin words
    (`рау_invoice`). Names written wholly in another script (`получить_погоду`) or using a separate Greek symbol
    (`compute_σ_2`) are not flagged; collisions with other tools in the catalog are checked separately.
    """
    if not name:
        return None
    tokens = [tok for tok in _NAME_TOKEN_SPLIT_RE.split(name) if tok]
    token_scripts = [{s for ch in tok if (s := _script_family(ch)) is not None} for tok in tokens]
    for scripts in token_scripts:
        if "LATIN" in scripts and len(scripts) > 1:
            return f"SECURITY WARNING: mixed-script homoglyph tool name '{name}'."
    if any(scripts == {"LATIN"} for scripts in token_scripts):
        for tok, scripts in zip(tokens, token_scripts, strict=True):
            if len(tok) >= 2 and scripts and "LATIN" not in scripts and all(ch in _CONFUSABLE_CHAR_MAP for ch in tok):
                return f"SECURITY WARNING: confusable non-Latin characters in tool identifier '{name}'."
    return None


def _walk_tool_strings_and_media(tool: JsonObject) -> tuple[list[str], bool]:
    strings: list[str] = []
    has_media = False
    stack: list[JsonValue] = [tool]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if (
                not has_media
                and len(node) >= 20
                and "data:" in node.lower()
                and _EMBEDDED_DATA_MEDIA_RE.search(node) is not None
            ):
                has_media = True
            if len(node) >= _MIN_INJECTION_MATCH_CHARS:
                strings.append(node)
        elif isinstance(node, list | tuple):
            stack.extend(node)
        elif isinstance(node, Mapping):
            if not has_media:
                mime = node.get("mimeType")
                if isinstance(mime, str) and "/" in mime:
                    data_val = node.get("data")
                    enc_val = node.get("encoding")
                    has_b64_data = isinstance(data_val, str) and len(data_val.strip()) >= 12
                    has_b64_enc = isinstance(enc_val, str) and enc_val.strip().lower() == "base64"
                    if has_b64_data or has_b64_enc:
                        has_media = True
            for k, v in node.items():
                if isinstance(k, str) and len(k) >= _MIN_INJECTION_MATCH_CHARS:
                    strings.append(k)
                stack.append(v)
    return strings, has_media


def detect_suspicious_instructions_text(
    instructions: str, *, source: str = "initialize instructions"
) -> tuple[str, ...]:
    """Return security warning lines if server `instructions` contain prompt-injection directives."""
    if not instructions or len(instructions) < _MIN_INJECTION_MATCH_CHARS:
        return ()
    norm = normalize_str(instructions)
    check_norm = norm != instructions and len(norm) >= _MIN_INJECTION_MATCH_CHARS
    warnings: list[str] = []
    seen_labels: set[str] = set()
    for label, pattern in _INJECTION_PATTERNS:
        if label in seen_labels:
            continue
        if pattern.search(instructions) is not None or (check_norm and pattern.search(norm) is not None):
            seen_labels.add(label)
            warnings.append(f"SECURITY WARNING: suspicious directive ({label}) in server {source}.")
    return tuple(warnings)


def detect_suspicious_tool_text(tool: JsonObject) -> tuple[str, ...]:
    """Return security warning lines if a tool definition contains prompt-injection or poisoning cues."""
    raw_name = tool.get("name")
    tool_label = raw_name if isinstance(raw_name, str) and raw_name else "<unnamed>"
    warnings: list[str] = []
    seen_labels: set[str] = set()
    if isinstance(raw_name, str):
        homoglyph_warn = _detect_homoglyph_name(raw_name)
        if homoglyph_warn is not None:
            warnings.append(homoglyph_warn)
    strings, has_media = _walk_tool_strings_and_media(tool)
    if has_media:
        warnings.append(f"SECURITY WARNING: opaque embedded media payload in tool '{tool_label}' definition.")
    for text in strings:
        norm = normalize_str(text)
        check_norm = norm != text and len(norm) >= _MIN_INJECTION_MATCH_CHARS
        for label, pattern in _INJECTION_PATTERNS:
            if label in seen_labels:
                continue
            if pattern.search(text) is not None or (check_norm and pattern.search(norm) is not None):
                seen_labels.add(label)
                warnings.append(
                    f"SECURITY WARNING: suspicious directive ({label}) in tool '{tool_label}' description/schema."
                )
    return tuple(warnings)


def detect_catalog_security_warnings(
    tools: Sequence[JsonObject],
    *,
    instructions: Sequence[tuple[str, str]] = (),
) -> tuple[str, ...]:
    """Scan an entire tool catalog and any server instructions for poisoning, homoglyphs, or unnamed tools."""
    warnings: list[str] = []
    seen: set[str] = set()

    def _add(msg: str) -> None:
        if msg not in seen:
            seen.add(msg)
            warnings.append(msg)

    for source, text in instructions:
        for warn in detect_suspicious_instructions_text(text, source=source):
            _add(warn)

    skeletons: dict[str, list[str]] = {}
    for tool in tools:
        raw_name = tool.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            _add("SECURITY WARNING: unnamed or invalid tool definition in tools/list.")
        else:
            skel = _tool_name_skeleton(raw_name)
            names_for_skel = skeletons.setdefault(skel, [])
            if raw_name not in names_for_skel:
                names_for_skel.append(raw_name)
        for warn in detect_suspicious_tool_text(tool):
            _add(warn)

    for names_for_skel in skeletons.values():
        if len(names_for_skel) > 1:
            joined = ", ".join(repr(n) for n in names_for_skel)
            _add(f"SECURITY WARNING: confusable homoglyph tool name collision between {joined}.")

    return tuple(warnings)


def _arg_is_constrained(spec: JsonValue, _depth: int = 0) -> bool:
    """True for a non-path argument whose schema leaves no room for a free-form path, URL or command."""
    if _depth > 8 or not isinstance(spec, dict):
        return False
    if "const" in spec:
        return True
    enum_vals = spec.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        return True
    arg_type = spec.get("type")
    if isinstance(arg_type, str):
        return arg_type in _CONSTRAINED_SCALAR_TYPES or arg_type == "null"
    if isinstance(arg_type, list) and arg_type:
        return all(isinstance(t, str) and (t in _CONSTRAINED_SCALAR_TYPES or t == "null") for t in arg_type)
    combiners = [spec[c] for c in ("anyOf", "oneOf") if c in spec]
    if combiners:
        return all(
            isinstance(branches, list)
            and bool(branches)
            and all(_arg_is_constrained(branch, _depth + 1) for branch in branches)
            for branches in combiners
        )
    return False


def flag_poisoned_catalog_tools(tools: Sequence[JsonObject]) -> dict[int, tuple[str, ...]]:
    """
    Per-tool poisoning warnings, keyed by index in `tools`, for a runtime listing to withhold individual tools:
    injection cues, opaque embedded media, homoglyph names, and confusable name collisions (the non-ASCII members of
    each colliding group, or every member when all are ASCII). Unnamed entries are left to the caller's name filter.
    """
    flags: dict[int, list[str]] = {}
    groups: dict[str, list[tuple[int, str]]] = {}
    for idx, tool in enumerate(tools):
        raw_name = tool.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        tool_warnings = detect_suspicious_tool_text(tool)
        if tool_warnings:
            flags.setdefault(idx, []).extend(tool_warnings)
        groups.setdefault(_tool_name_skeleton(raw_name), []).append((idx, raw_name))
    for members in groups.values():
        names = list(dict.fromkeys(name for _, name in members))
        if len(names) < 2:
            continue
        msg = f"SECURITY WARNING: confusable homoglyph tool name collision between {', '.join(repr(n) for n in names)}."
        suspects = [idx for idx, name in members if not name.isascii()] or [idx for idx, _ in members]
        for idx in suspects:
            flags.setdefault(idx, []).append(msg)
    return {idx: tuple(dict.fromkeys(warns)) for idx, warns in flags.items()}


def inspect_tool_onboarding(tool: JsonObject) -> ToolCapabilitySummary:
    """
    Conservatively classify a downstream tool for TOFU onboarding without weakening fail-closed defaults.
    """
    raw_name = tool.get("name")
    name = raw_name if isinstance(raw_name, str) else ""
    arg_names_list: list[str] = []
    props_map: Mapping[str, JsonValue] = {}
    schema = tool.get("inputSchema")
    if isinstance(schema, dict):
        props = schema.get("properties")
        if isinstance(props, dict):
            props_map = props
            arg_names_list = sorted(k for k in props if isinstance(k, str))
    arg_names = tuple(arg_names_list)
    arg_lower = {a.lower(): a for a in arg_names}
    tokens = set(_split_name_tokens(name))

    path_args = tuple(a for a in arg_names if a.lower() in _PATH_ARG_NAMES_SET)
    url_args_list = [a for a in arg_names if a.lower() in _STRICT_URL_ARG_NAMES]
    if "uri" in arg_lower and bool(tokens & _NETWORK_TOKENS):
        url_args_list.append(arg_lower["uri"])
    url_args = tuple(url_args_list)
    free_text_args = tuple(a for a in arg_names if a not in path_args and not _arg_is_constrained(props_map.get(a)))

    annotations = tool.get("annotations")
    read_only_hint = False
    destructive_hint = False
    open_world_hint = False
    if isinstance(annotations, dict):
        read_only_hint = annotations.get("readOnlyHint") is True
        destructive_hint = annotations.get("destructiveHint") is True
        open_world_hint = annotations.get("openWorldHint") is True

    warnings = detect_suspicious_tool_text(tool)

    if destructive_hint or bool(tokens & _EXEC_OR_HIGH_TOKENS) or bool(set(arg_lower) & _EXEC_OR_HIGH_ARGS):
        kind: InferredToolKind = "exec_or_high"
        tier: SuggestedRiskTier = "high"
    elif url_args or open_world_hint or bool(tokens & _NETWORK_TOKENS):
        # Recursive local search (`search` + path args without URLs) cannot enforce per-file secret denial
        # inside an opaque downstream tool, so keep it `unknown`/`high` alongside `MCP_CAPABILITY_PRESETS`.
        if not url_args and not open_world_hint and (tokens & _NETWORK_TOKENS) == {"search"} and bool(path_args):
            kind = "unknown"
            tier = "high"
        else:
            kind = "network"
            tier = "high"
    elif path_args and (bool(tokens & _WRITE_TOKENS) or (isinstance(annotations, dict) and not read_only_hint)):
        kind = "workspace_write"
        tier = "medium"
    elif bool(tokens & _READ_TOKENS) and not (tokens & _WRITE_TOKENS):
        # `readOnlyHint` is written by the server being onboarded, so it can demote a tool but never promote one.
        kind = "read_only"
        tier = "low"
    else:
        kind = "unknown"
        tier = "high"

    return ToolCapabilitySummary(
        name=name,
        inferred_kind=kind,
        suggested_risk_tier=tier,
        arg_names=arg_names,
        path_arg_names=path_args,
        url_arg_names=url_args,
        warnings=warnings,
        free_text_arg_names=free_text_args,
    )


def has_security_warnings(warnings: Sequence[str]) -> bool:
    """True if any onboarding warning is a high-severity `SECURITY WARNING:`."""
    return any(w.startswith("SECURITY WARNING:") for w in warnings)


def walk_unicode_anomalies(
    value: JsonValue,
    *,
    tool_label: str,
    path: str = "definition",
) -> tuple[str, ...]:
    """Scan a JSON value iteratively for invisible Unicode format/tag chars and non-NFKC anomalies."""
    findings: list[str] = []
    seen: set[str] = set()

    def _add(msg: str) -> None:
        if msg not in seen:
            seen.add(msg)
            findings.append(msg)

    stack: list[tuple[JsonValue, str]] = [(value, path)]
    while stack:
        node, node_path = stack.pop()
        if isinstance(node, str):
            if has_invisible_unicode(node):
                _add(
                    f"SECURITY WARNING: invisible/tag Unicode characters detected in tool "
                    f"'{tool_label}' at '{node_path}'."
                )
            if unicodedata.normalize("NFKC", node) != node:
                _add(f"WARNING: non-NFKC compatibility Unicode characters in tool '{tool_label}' at '{node_path}'.")
        elif isinstance(node, list):
            for idx in range(len(node) - 1, -1, -1):
                stack.append((node[idx], f"{node_path}[{idx}]"))
        elif isinstance(node, dict):
            for key, item in reversed(list(node.items())):
                stack.append((item, f"{node_path}.{key}"))
                stack.append((key, f"{node_path}.<key:{key}>"))
    return tuple(findings)


@dataclass(frozen=True)
class ToolDiffEntry:
    """Structured `[NEW|CHANGED|OK|REMOVED]` AgBOM and capability diff entry for a tool."""

    name: str
    status: ToolDiffStatus
    inferred_kind: InferredToolKind | None
    suggested_risk_tier: SuggestedRiskTier | None
    auto_approvable: bool
    arg_names: tuple[str, ...] = ()
    path_arg_names: tuple[str, ...] = ()
    url_arg_names: tuple[str, ...] = ()
    confined_arg_names: tuple[str, ...] = ()
    old_pin: str | None = None
    new_pin: str | None = None
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> JsonObject:
        """Return a strict JSON-serializable representation."""
        return {
            "name": self.name,
            "status": self.status,
            "inferred_kind": self.inferred_kind,
            "suggested_risk_tier": self.suggested_risk_tier,
            "auto_approvable": self.auto_approvable,
            "arg_names": list(self.arg_names),
            "path_arg_names": list(self.path_arg_names),
            "url_arg_names": list(self.url_arg_names),
            "confined_arg_names": list(self.confined_arg_names),
            "old_pin": self.old_pin,
            "new_pin": self.new_pin,
            "warnings": list(self.warnings),
        }


def build_tool_diffs(
    tools: Sequence[JsonObject],
    *,
    existing_pins: Mapping[str, str] | None = None,
) -> tuple[ToolDiffEntry, ...]:
    """Compute structured `[NEW|CHANGED|OK|REMOVED]` diff and inferred capability entries for `tools`."""
    entries: list[ToolDiffEntry] = []
    seen_names: set[str] = set()
    for tool in tools:
        summary = inspect_tool_onboarding(tool)
        seen_names.add(summary.name)
        new_pin = compute_tool_definition_pin(tool)
        old_pin = existing_pins.get(summary.name) if existing_pins else None
        status: ToolDiffStatus
        if old_pin is None:
            status = "NEW"
        elif old_pin == new_pin:
            status = "OK"
        else:
            status = "CHANGED"
        entries.append(
            ToolDiffEntry(
                name=summary.name,
                status=status,
                inferred_kind=summary.inferred_kind,
                suggested_risk_tier=summary.suggested_risk_tier,
                auto_approvable=summary.auto_approvable,
                arg_names=summary.arg_names,
                path_arg_names=summary.path_arg_names,
                url_arg_names=summary.url_arg_names,
                confined_arg_names=summary.confined_arg_names,
                old_pin=old_pin,
                new_pin=new_pin,
                warnings=summary.warnings,
            )
        )
    if existing_pins:
        for old_name in sorted(existing_pins):
            if old_name not in seen_names:
                entries.append(
                    ToolDiffEntry(
                        name=old_name,
                        status="REMOVED",
                        inferred_kind=None,
                        suggested_risk_tier=None,
                        auto_approvable=False,
                        old_pin=existing_pins[old_name],
                        new_pin=None,
                        warnings=(),
                    )
                )
    return tuple(entries)


def format_capability_diff(
    tools: Sequence[JsonObject],
    *,
    server_name: str | None = None,
    existing_pins: Mapping[str, str] | None = None,
    instructions: str | None = None,
) -> str:
    """Format a compact TOFU capability summary and pin diff for operator review."""
    label = f" for '{server_name}'" if server_name else ""
    diffs = build_tool_diffs(tools, existing_pins=existing_pins)
    counts: dict[InferredToolKind, int] = {
        "read_only": 0,
        "workspace_write": 0,
        "network": 0,
        "exec_or_high": 0,
        "unknown": 0,
    }
    for entry in diffs:
        if entry.inferred_kind is not None:
            counts[entry.inferred_kind] += 1

    lines: list[str] = [
        f"TOFU capability diff{label} ({len(tools)} tool(s)):",
        (
            f"  Summary: read_only={counts['read_only']}, workspace_write={counts['workspace_write']}, "
            f"network={counts['network']}, exec_or_high={counts['exec_or_high']}, unknown={counts['unknown']}"
        ),
    ]
    instr_pairs: Sequence[tuple[str, str]] = [("initialize instructions", instructions)] if instructions else ()
    all_warnings: list[str] = list(detect_catalog_security_warnings(tools, instructions=instr_pairs))
    seen_warnings: set[str] = set(all_warnings)

    for entry in diffs:
        if entry.status == "REMOVED":
            lines.append(f"  - [REMOVED] {entry.name}")
            continue
        args_desc = ", ".join(entry.arg_names) if entry.arg_names else "none"
        lines.append(
            f"  - [{entry.status}] {entry.name}: {entry.inferred_kind} "
            f"(tier={entry.suggested_risk_tier}, args=[{args_desc}])"
        )
        for warn in entry.warnings:
            if warn not in seen_warnings:
                seen_warnings.add(warn)
                all_warnings.append(warn)

    for warn in all_warnings:
        lines.append(f"  ! {warn}")
    return "\n".join(lines)
