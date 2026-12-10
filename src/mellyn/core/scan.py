"""
Unified standard-library scanning and redaction core for Mellyn Security.

Shared facade and nested-payload walker backed by `mellyn.core.scan_text`,
`mellyn.core.scan_canary`, and `mellyn.core.scan_secrets`.

Strict DAG & bare-venv invariant: imports ONLY from the Python standard library,
`mellyn.core.normalize`, and the `mellyn.core.scan_*` leaf submodules.
"""

from __future__ import annotations

import math
import re
from collections.abc import Sequence
from typing import Any

from mellyn.core.normalize import JsonValue, normalize_str
from mellyn.core.scan_canary import (
    _canary_present_in_prepared,
    _extract_split_views_and_pieces,
    _find_split_canaries_in_extracted,
    _PreparedCanaryText,
    _redact_canary_with_prepared,
    canary_present,
)
from mellyn.core.scan_canary import (
    _canary_signature as _canary_signature,
)
from mellyn.core.scan_canary import (
    _CanarySignature as _CanarySignature,
)
from mellyn.core.scan_canary import (
    _iter_json_strings as _iter_json_strings,
)
from mellyn.core.scan_canary import (
    _redact_canary_with_norm as _redact_canary_with_norm,
)
from mellyn.core.scan_canary import (
    _split_fragments_cover_canary as _split_fragments_cover_canary,
)
from mellyn.core.scan_canary import (
    any_canary_present as any_canary_present,
)
from mellyn.core.scan_canary import (
    any_canary_present_in_json as any_canary_present_in_json,
)
from mellyn.core.scan_canary import (
    canary_present_in_json as canary_present_in_json,
)
from mellyn.core.scan_canary import (
    canary_present_in_text as canary_present_in_text,
)
from mellyn.core.scan_canary import (
    extract_split_canary_views as extract_split_canary_views,
)
from mellyn.core.scan_canary import (
    redact_canaries_in_text as redact_canaries_in_text,
)
from mellyn.core.scan_canary import (
    redact_canary_in_text as redact_canary_in_text,
)
from mellyn.core.scan_canary import (
    split_fragment_length as split_fragment_length,
)
from mellyn.core.scan_secrets import (
    _URL_USERINFO_SECRET_RE as _URL_USERINFO_SECRET_RE,
)
from mellyn.core.scan_secrets import (
    KNOWN_SECRET_RULES as KNOWN_SECRET_RULES,
)
from mellyn.core.scan_secrets import (
    SECRET_REDACTION_PATTERNS as SECRET_REDACTION_PATTERNS,
)
from mellyn.core.scan_secrets import (
    _scan_secrets_all_layers,
)
from mellyn.core.scan_secrets import (
    redact_core_secrets as redact_core_secrets,
)
from mellyn.core.scan_secrets import (
    redact_encoded_secret_tokens as redact_encoded_secret_tokens,
)
from mellyn.core.scan_text import (
    _CREDENTIAL_ASSIGN_RE,
    _FULL_REDACTION_PLACEHOLDERS,
    _JWT_TOKEN_RE,
    _MAX_SCAN_DEPTH,
    _OPAQUE_TOKEN_RE,
    CoreScanOutcome,
    ScanFinding,
    ScannerConfig,
    ScanResult,
    _hash_match,
    _is_high_entropy_candidate,
)
from mellyn.core.scan_text import (
    _ENCODED_SECRET_DECODERS as _ENCODED_SECRET_DECODERS,
)
from mellyn.core.scan_text import (
    _INVISIBLE_UNICODE_RE as _INVISIBLE_UNICODE_RE,
)
from mellyn.core.scan_text import (
    MAX_SCAN_DEPTH as MAX_SCAN_DEPTH,
)
from mellyn.core.scan_text import (
    SPLIT_COVERAGE_MIN_CANARY_CHARS as SPLIT_COVERAGE_MIN_CANARY_CHARS,
)
from mellyn.core.scan_text import (
    inspect_base64_image as inspect_base64_image,
)
from mellyn.core.scan_text import (
    invisible_unicode_tools as invisible_unicode_tools,
)
from mellyn.core.scan_text import (
    normalize_scan_text as normalize_scan_text,
)
from mellyn.core.scan_text import (
    shannon_entropy as shannon_entropy,
)
from mellyn.core.scan_text import (
    strip_invisible_unicode as strip_invisible_unicode,
)
from mellyn.core.scan_text import (
    unescape_text as unescape_text,
)

# Preserve `canary_present` as an explicit module re-export as well as calling it internally.
canary_present = canary_present

__all__ = [
    "KNOWN_SECRET_RULES",
    "MAX_SCAN_DEPTH",
    "SECRET_REDACTION_PATTERNS",
    "SPLIT_COVERAGE_MIN_CANARY_CHARS",
    "CoreScanOutcome",
    "ScanFinding",
    "ScanResult",
    "ScannerConfig",
    "_CREDENTIAL_ASSIGN_RE",
    "_CanarySignature",
    "_ENCODED_SECRET_DECODERS",
    "_FULL_REDACTION_PLACEHOLDERS",
    "_INVISIBLE_UNICODE_RE",
    "_JWT_TOKEN_RE",
    "_MAX_SCAN_DEPTH",
    "_OPAQUE_TOKEN_RE",
    "_URL_USERINFO_SECRET_RE",
    "_canary_signature",
    "_extract_split_views_and_pieces",
    "_hash_match",
    "_is_high_entropy_candidate",
    "_iter_json_strings",
    "_redact_canary_with_norm",
    "_scan_secrets_all_layers",
    "_split_fragments_cover_canary",
    "any_canary_present",
    "any_canary_present_in_json",
    "canary_present",
    "canary_present_in_json",
    "canary_present_in_text",
    "extract_split_canary_views",
    "inspect_base64_image",
    "invisible_unicode_tools",
    "normalize_scan_text",
    "redact_canaries_in_text",
    "redact_canary_in_text",
    "redact_core_secrets",
    "redact_encoded_secret_tokens",
    "scan_payload_core",
    "scan_value",
    "shannon_entropy",
    "split_fragment_length",
    "strip_invisible_unicode",
    "unescape_text",
]

_DATA_URI_PREFIX_RE = re.compile(r"(?i)data:[a-z0-9.+-]+/[a-z0-9.+-]+(?:;[a-z0-9.+-]+=[a-z0-9.+-]+)*;base64,$")


def _scan_blocked_patterns(
    sanitized: str,
    *,
    field_path: str,
    blocked_regexes: tuple[tuple[str, re.Pattern[str]], ...],
    findings: list[ScanFinding],
) -> tuple[str, bool]:
    blocked_hit = False
    for rule_id, blk_pattern in blocked_regexes:
        for skip_placeholder in (False, True):
            candidate = normalize_str(sanitized) if skip_placeholder else sanitized
            if skip_placeholder and candidate == sanitized:
                continue
            matches = [
                m
                for m in blk_pattern.finditer(candidate)
                if not (skip_placeholder and m.group(0) == "[REDACTED_BLOCKED]")
            ]
            if not matches:
                continue
            blocked_hit = True
            for m in matches:
                findings.append(
                    ScanFinding(
                        kind="blocked_pattern",
                        rule_id=rule_id,
                        field_path=field_path,
                        match_sha256=_hash_match(m.group(0)),
                    )
                )
            sanitized = (
                blk_pattern.sub(
                    lambda m: m.group(0) if m.group(0) == "[REDACTED_BLOCKED]" else "[REDACTED_BLOCKED]",
                    candidate,
                )
                if skip_placeholder
                else blk_pattern.sub("[REDACTED_BLOCKED]", candidate)
            )
    return sanitized, blocked_hit


def _scan_high_entropy(
    sanitized: str,
    *,
    field_path: str,
    entropy_threshold: float,
    min_entropy_length: int,
    findings: list[ScanFinding],
) -> tuple[str, bool]:
    entropy_hit = False

    def _scan_image_metadata(meta_texts: tuple[str, ...]) -> bool:
        nonlocal entropy_hit
        meta_hit = False
        for meta_text in meta_texts:
            if not meta_text:
                continue
            _, hit = _scan_high_entropy(
                meta_text,
                field_path=f"{field_path}#meta",
                entropy_threshold=entropy_threshold,
                min_entropy_length=min_entropy_length,
                findings=findings,
            )
            if hit:
                meta_hit = True
                entropy_hit = True
        return meta_hit

    img_fmt, img_meta = inspect_base64_image(sanitized)
    if img_fmt is not None:
        if _scan_image_metadata(img_meta):
            return "[REDACTED_HIGH_ENTROPY]", True
        return sanitized, False

    def _record(rule_id: str, matched: str) -> str:
        nonlocal entropy_hit
        entropy_hit = True
        findings.append(
            ScanFinding(
                kind="high_entropy",
                rule_id=rule_id,
                field_path=field_path,
                match_sha256=_hash_match(matched),
            )
        )
        return "[REDACTED_HIGH_ENTROPY]"

    def _redact_contextual(m: re.Match[str]) -> str:
        candidate = m.group(1)
        if candidate not in _FULL_REDACTION_PLACEHOLDERS and _is_high_entropy_candidate(
            candidate, threshold=entropy_threshold, min_length=min_entropy_length, contextual=True
        ):
            replacement = _record("high-entropy-credential", candidate)
            return f"{m.group(0)[: m.start(1) - m.start(0)]}{replacement}{m.group(0)[m.end(1) - m.start(0) :]}"
        return m.group(0)

    sanitized = _CREDENTIAL_ASSIGN_RE.sub(_redact_contextual, sanitized)
    if len(sanitized) < min_entropy_length:
        return sanitized, entropy_hit

    def _redact_jwt(m: re.Match[str]) -> str:
        token = m.group(1)
        sig = token.rsplit(".", 1)[1]
        if _is_high_entropy_candidate(
            sig, threshold=entropy_threshold, min_length=min(min_entropy_length, 16), contextual=False
        ):
            return _record("high-entropy-token", token)
        return token

    def _redact_standalone(m: re.Match[str]) -> str:
        candidate = m.group(1)
        prefix_slice = sanitized[max(0, m.start(1) - 128) : m.start(1)]
        prefix_match = _DATA_URI_PREFIX_RE.search(prefix_slice)
        inspect_target = f"{prefix_match.group(0)}{candidate}" if prefix_match is not None else candidate
        cand_fmt, cand_meta = inspect_base64_image(inspect_target)
        if cand_fmt is not None:
            if _scan_image_metadata(cand_meta):
                return "[REDACTED_HIGH_ENTROPY]"
            return candidate
        if _is_high_entropy_candidate(
            candidate, threshold=entropy_threshold, min_length=min_entropy_length, contextual=False
        ):
            return _record("high-entropy-token", candidate)
        return candidate

    sanitized = _JWT_TOKEN_RE.sub(_redact_jwt, sanitized)
    sanitized = _OPAQUE_TOKEN_RE.sub(_redact_standalone, sanitized)
    return sanitized, entropy_hit


def _scan_single_string(
    text: str,
    *,
    field_path: str,
    canary_tokens: tuple[str, ...],
    block_known_secrets: bool,
    blocked_regexes: tuple[tuple[str, re.Pattern[str]], ...],
    detect_high_entropy: bool,
    entropy_threshold: float,
    min_entropy_length: int,
    findings: list[ScanFinding],
    matched_canary_indices: set[int],
) -> tuple[str, bool, bool, bool, bool]:
    sanitized = text
    canary_hit = False
    secret_hit = False
    entropy_hit = False
    blocked_hit = False

    # 1. Planted canary tokens (run all configured canaries; no early break; share decoded/normalized views)
    if canary_tokens:
        prepared: _PreparedCanaryText | None = _PreparedCanaryText(normalize_str(sanitized))
        orig_prepared: _PreparedCanaryText | None = None
        for idx, canary in enumerate(canary_tokens):
            rule_id = f"canary-{idx}"
            if prepared is None:
                prepared = _PreparedCanaryText(normalize_str(sanitized))
            next_sanitized, matched = _redact_canary_with_prepared(sanitized, prepared, canary)
            if not matched and sanitized != text:
                if orig_prepared is None:
                    orig_prepared = _PreparedCanaryText(normalize_str(text))
                if _canary_present_in_prepared(orig_prepared, canary):
                    matched = True
            if matched:
                canary_hit = True
                matched_canary_indices.add(idx)
                findings.append(
                    ScanFinding(
                        kind="canary",
                        rule_id=rule_id,
                        field_path=field_path,
                        match_sha256=_hash_match(canary),
                    )
                )
            if next_sanitized != sanitized:
                sanitized = next_sanitized
                prepared = None

    # 2. All 13 secret rules across raw, normalized, 1x/2x percent-decoded, unescaped, and encoded layers
    if block_known_secrets:
        if sanitized == "[REDACTED_CANARY]" and text != "[REDACTED_CANARY]":
            _, secret_hit = _scan_secrets_all_layers(text, field_path=field_path, findings=findings)
        else:
            sanitized, secret_hit = _scan_secrets_all_layers(sanitized, field_path=field_path, findings=findings)

    # 3. Blocked regex patterns from policy (checked against normalized form too)
    if blocked_regexes:
        sanitized, blocked_hit = _scan_blocked_patterns(
            sanitized, field_path=field_path, blocked_regexes=blocked_regexes, findings=findings
        )

    # 4. Deterministic high-entropy secret candidates (when enabled)
    if detect_high_entropy and math.isfinite(entropy_threshold) and len(sanitized) >= min(min_entropy_length, 16):
        sanitized, entropy_hit = _scan_high_entropy(
            sanitized,
            field_path=field_path,
            entropy_threshold=entropy_threshold,
            min_entropy_length=min_entropy_length,
            findings=findings,
        )

    return sanitized, canary_hit, secret_hit, entropy_hit, blocked_hit


def _compile_blocked_patterns(blocked_patterns: Sequence[str]) -> tuple[tuple[str, re.Pattern[str]], ...]:
    return tuple((f"blocked-pattern-{idx}", re.compile(raw)) for idx, raw in enumerate(blocked_patterns) if raw)


def scan_payload_core(
    payload: Any,
    *,
    canary_tokens: Sequence[str] = (),
    block_known_secrets: bool = True,
    blocked_patterns: Sequence[str] = (),
    detect_high_entropy: bool = True,
    entropy_threshold: float = 4.0,
    min_entropy_length: int = 20,
    redact: bool = True,
) -> CoreScanOutcome:
    """
    Scan `payload` iteratively with an explicit stack (no recursion) for planted canaries (including
    split keys/values across containers), all 13 known secret rules, blocked regex patterns, optional
    high-entropy tokens, and nesting depth > `MAX_SCAN_DEPTH` (`nesting-too-deep`).
    """
    clean_canaries = tuple(t for t in canary_tokens if t)
    compiled_blocked = _compile_blocked_patterns(blocked_patterns)
    findings: list[ScanFinding] = []
    matched_canary_indices: set[int] = set()

    c_hit = s_hit = e_hit = b_hit = False
    too_deep = False
    leaf_count = 0

    root_box: list[Any] = [payload]

    def _assign(parent: Any, slot: Any, value: Any) -> None:
        if redact:
            parent[slot] = value

    # Stack entries: (parent_container, slot_key_or_idx, field_path, value, depth)
    stack: list[tuple[Any, Any, str, Any, int]] = [(root_box, 0, "$", payload, 0)]
    while stack:
        parent, slot, path, node, depth = stack.pop()
        if depth > _MAX_SCAN_DEPTH:
            too_deep = True

        if isinstance(node, str):
            leaf_count += 1
            if not node:
                _assign(parent, slot, node)
                continue
            r_str, c, s, e, b = _scan_single_string(
                node,
                field_path=path,
                canary_tokens=clean_canaries,
                block_known_secrets=block_known_secrets,
                blocked_regexes=compiled_blocked,
                detect_high_entropy=detect_high_entropy,
                entropy_threshold=entropy_threshold,
                min_entropy_length=min_entropy_length,
                findings=findings,
                matched_canary_indices=matched_canary_indices,
            )
            _assign(parent, slot, r_str)
            c_hit = c_hit or c
            s_hit = s_hit or s
            e_hit = e_hit or e
            b_hit = b_hit or b
        elif isinstance(node, list | tuple):
            out_list: list[Any] | None = [None] * len(node) if redact else None
            _assign(parent, slot, out_list)
            for idx in range(len(node) - 1, -1, -1):
                stack.append((out_list, idx, f"{path}[{idx}]", node[idx], depth + 1))
        elif isinstance(node, dict):
            out_dict: dict[Any, Any] | None = {} if redact else None
            _assign(parent, slot, out_dict)
            pending_children: list[tuple[Any, str, Any]] = []
            for raw_k, raw_v in node.items():
                rk: Any
                key_label: str
                if isinstance(raw_k, str):
                    leaf_count += 1
                    if not raw_k:
                        rk = raw_k
                        key_label = raw_k
                    else:
                        key_hash = _hash_match(raw_k)[:12]
                        rk, ck, sk, ek, bk = _scan_single_string(
                            raw_k,
                            field_path=f"{path}.<key:{key_hash}>",
                            canary_tokens=clean_canaries,
                            block_known_secrets=block_known_secrets,
                            blocked_regexes=compiled_blocked,
                            detect_high_entropy=detect_high_entropy,
                            entropy_threshold=entropy_threshold,
                            min_entropy_length=min_entropy_length,
                            findings=findings,
                            matched_canary_indices=matched_canary_indices,
                        )
                        c_hit = c_hit or ck
                        s_hit = s_hit or sk
                        e_hit = e_hit or ek
                        b_hit = b_hit or bk
                        key_label = f"<redacted_key:{key_hash}>" if (ck or sk or ek or bk) else raw_k
                else:
                    rk = raw_k
                    key_label = str(raw_k)
                if redact and out_dict is not None:
                    out_dict[rk] = None
                pending_children.append((rk, f"{path}.{key_label}", raw_v))
            for rk, child_path, raw_v in reversed(pending_children):
                stack.append((out_dict, rk, child_path, raw_v, depth + 1))
        else:
            _assign(parent, slot, node)

    redacted = root_box[0] if redact else None

    if isinstance(payload, list | tuple | dict) and clean_canaries and leaf_count > 1:
        split_target = redacted if redact else payload
        val_info, key_info, both_info, norm_pieces, total_norm_chars = _extract_split_views_and_pieces(
            split_target, max_chars=None
        )
        if any(info[1] >= 2 for info in (val_info, key_info, both_info)):
            split_indices = _find_split_canaries_in_extracted(
                clean_canaries,
                skip_indices=set() if redact else matched_canary_indices,
                val_view_info=val_info,
                key_view_info=key_info,
                both_view_info=both_info,
                norm_pieces=norm_pieces,
                total_norm_chars=total_norm_chars,
                include_single_piece_views=False,
            )
            for idx in split_indices:
                canary = clean_canaries[idx]
                c_hit = True
                findings.append(
                    ScanFinding(
                        kind="canary",
                        rule_id=f"canary-{idx}",
                        field_path="$[split]",
                        match_sha256=_hash_match(canary),
                    )
                )
            if redact and split_indices:
                redacted = "[REDACTED_CANARY]"

    if too_deep:
        # No legitimate MCP payload nests past MAX_SCAN_DEPTH; deeper input is rejected fail-closed.
        b_hit = True
        findings.append(
            ScanFinding(
                kind="structure",
                rule_id="nesting-too-deep",
                field_path="$",
                match_sha256=_hash_match(""),
            )
        )

    clean = not (c_hit or s_hit or e_hit or b_hit)
    return CoreScanOutcome(
        clean=clean,
        canary_matched=c_hit,
        secret_matched=s_hit,
        high_entropy_matched=e_hit,
        blocked_pattern_matched=b_hit,
        findings=tuple(findings),
        redacted_payload=redacted,
    )


def scan_value(payload: JsonValue | Any, config: ScannerConfig) -> ScanResult:
    """Scan nested JSON/Python payloads using `ScannerConfig` through the unified stdlib core."""
    outcome = scan_payload_core(
        payload,
        canary_tokens=config.canary_tokens,
        block_known_secrets=config.block_known_secrets,
        blocked_patterns=config.blocked_patterns,
        detect_high_entropy=config.detect_high_entropy,
        entropy_threshold=config.entropy_threshold,
        min_entropy_length=config.min_entropy_length,
        redact=False,
    )
    return ScanResult(
        clean=outcome.clean,
        canary_matched=outcome.canary_matched,
        secret_matched=outcome.secret_matched,
        blocked_pattern_matched=outcome.blocked_pattern_matched,
        findings=outcome.findings,
        high_entropy_matched=outcome.high_entropy_matched,
    )
