"""
Canonical Unicode & JSON normalization primitives.

Guarantees deterministic SHA-256 inputs across AgBOM tool pins and audit ledger entries:
  1. Detects and strips invisible Unicode format characters (`Cf`), Unicode Tags (`U+E0000`-`U+E007F`),
     variation selectors (`U+FE00`-`U+FE0F`, `U+E0100`-`U+E01EF`), and invisible fillers.
  2. Applies Unicode NFKC normalization recursively across strings, lists, and dict keys/values.
  3. Serializes canonical JSON using `sort_keys=True, separators=(",", ":"), ensure_ascii=False`.

Strict DAG invariant: imports only the Python standard library.
"""

from __future__ import annotations

import functools
import hashlib
import json
import math
import re
import unicodedata

type JsonScalar = str | int | float | bool | None
type JsonValue = JsonScalar | list[JsonValue] | dict[str, JsonValue]
type JsonObject = dict[str, JsonValue]

# Non-Cf codepoints frequently abused for invisible prompt/tag smuggling or blank rendering.
_EXTRA_INVISIBLE_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x034F,  # Combining Grapheme Joiner
        0x115F,  # Hangul Choseong Filler
        0x1160,  # Hangul Jungseong Filler
        0x17B4,  # Khmer Vowel Inherent Aq
        0x17B5,  # Khmer Vowel Inherent Aa
        0x180B,  # Mongolian Free Variation Selector One
        0x180C,  # Mongolian Free Variation Selector Two
        0x180D,  # Mongolian Free Variation Selector Three
        0x180E,  # Mongolian Vowel Separator
        0x200B,  # Zero Width Space (explicit in addition to Cf)
        0x200C,  # Zero Width Non-Joiner
        0x200D,  # Zero Width Joiner
        0x2060,  # Word Joiner
        0x2800,  # Braille Pattern Blank
        0x3164,  # Hangul Filler
        0xFEFF,  # Zero Width No-Break Space / BOM
        0xFFA0,  # Halfwidth Hangul Filler
    }
)


def is_invisible_codepoint(char: str) -> bool:
    """Return True if `char` is an invisible tag, format (`Cf`), variation selector, or blank filler."""
    cp = ord(char)
    if 0xE0000 <= cp <= 0xE007F:  # Unicode Tags block
        return True
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:  # Variation Selectors & Supplement
        return True
    if unicodedata.category(char) == "Cf":  # All format characters (ZWSP, ZWNJ, ZWJ, bidi overrides, soft hyphen)
        return True
    return cp in _EXTRA_INVISIBLE_CODEPOINTS


# Every codepoint `is_invisible_codepoint` can accept lies in these planes: Cf characters are in planes 0, 1 and 14
# (a test scans the whole range to keep this true on each Python's Unicode version), the tags and the variation
# selector supplement are in plane 14, and the rest are in plane 0.
_INVISIBLE_SCAN_RANGES: tuple[range, ...] = (range(0x0000, 0x20000), range(0xE0000, 0xF0000))


def _ranges_class(codepoints: list[int]) -> str:
    parts: list[str] = []
    start = prev = codepoints[0]
    for cp in [*codepoints[1:], -1]:
        if cp == prev + 1:
            prev = cp
            continue
        parts.append(re.escape(chr(start)) if start == prev else f"{re.escape(chr(start))}-{re.escape(chr(prev))}")
        start = prev = cp
    return "[" + "".join(parts) + "]"


@functools.cache
def _invisible_re() -> re.Pattern[str]:
    """
    One compiled character class for exactly the codepoints `is_invisible_codepoint` accepts.

    Stripping with it runs in C. The per-character Python check it replaces cost about 0.3 s per MiB of non-ASCII
    text, and the scanner strips every decoded variant of a string, so a 1 MiB payload took seconds. Built once,
    on first use (about 0.04 s).
    """
    codepoints = [cp for span in _INVISIBLE_SCAN_RANGES for cp in span if is_invisible_codepoint(chr(cp))]
    return re.compile(_ranges_class(codepoints))


def strip_invisible(text: str) -> str:
    """Remove all invisible format, tag, variation-selector, and filler codepoints from `text`."""
    # No ASCII codepoint is invisible here (ASCII controls are category Cc, not Cf), so ASCII text is returned
    # as is. This is exact, not an approximation, and skips the scan on the common case.
    if text.isascii():
        return text
    return _invisible_re().sub("", text)


def normalize_str(text: str) -> str:
    """Strip invisible codepoints and apply NFKC normalization twice (idempotent against layered compatibility)."""
    if text.isascii():  # NFKC maps every ASCII string to itself, and nothing ASCII is invisible.
        return text
    stripped = strip_invisible(text)
    if unicodedata.is_normalized("NFKC", stripped):
        return stripped
    first = strip_invisible(unicodedata.normalize("NFKC", stripped))
    if first.isascii() or unicodedata.is_normalized("NFKC", first):
        return first
    return strip_invisible(unicodedata.normalize("NFKC", first))


def has_invisible_unicode(value: object) -> bool:
    """Iteratively return True if any string key or value inside `value` contains invisible codepoints."""
    stack: list[object] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if not node.isascii() and _invisible_re().search(node) is not None:
                return True
        elif isinstance(node, list | tuple):
            stack.extend(node)
        elif isinstance(node, dict):
            for k, v in node.items():
                stack.append(k if isinstance(k, str) else str(k))
                stack.append(v)
    return False


# Invisible runs that ordinary text needs inside a word. Only `MCPGateway` `tools/call` argument values allow them
# (`has_disallowed_invisible_unicode`): ZWNJ U+200C (Persian, Hindi and other scripts), ZWJ U+200D (emoji ZWJ
# sequences, Indic conjuncts), the text/emoji presentation selectors VS15 U+FE0E / VS16 U+FE0F (U+2764 U+FE0F), and
# VS15/VS16 followed by ZWJ (U+1F3F3 U+FE0F U+200D U+1F308). Every other invisible codepoint, including ZWSP, bidi
# controls, BOM and Unicode Tags, is never allowed. Dict keys, `resources/read` URIs, request IDs, tool definitions,
# `initialize.instructions` and the whole Airlock stay on the strict `has_invisible_unicode`.
_TEXT_SELECTOR_RUNS: frozenset[str] = frozenset({"\ufe0e", "\ufe0f"})
_TEXT_JOINER_RUNS: frozenset[str] = frozenset({"\u200c", "\u200d", "\ufe0e\u200d", "\ufe0f\u200d"})
# The only ASCII characters a selector may follow: keycap emoji bases (U+0031 U+FE0F U+20E3).
_KEYCAP_BASES: frozenset[str] = frozenset("#*0123456789")


@functools.cache
def _invisible_run_re() -> re.Pattern[str]:
    """Maximal runs of the codepoints `is_invisible_codepoint` accepts."""
    return re.compile(_invisible_re().pattern + "+")


def _is_text_neighbor(char: str) -> bool:
    """True if `char` may sit next to a joiner or selector: neither whitespace nor a control character (`Cc`)."""
    return not char.isspace() and unicodedata.category(char) != "Cc"


def _is_text_invisible_run(text: str, start: int, end: int) -> bool:
    """True if `text[start:end]`, a maximal invisible run, is a joiner or selector inside a word."""
    # Runs are maximal, so the characters either side of one (when present) are not invisible.
    if start == 0 or not _is_text_neighbor(text[start - 1]):
        return False
    prev = text[start - 1]
    run = text[start:end]
    # A selector (alone or before a ZWJ) follows an emoji or other non-ASCII base, or a keycap base; never `a`.
    if run[0] in _TEXT_SELECTOR_RUNS and prev.isascii() and prev not in _KEYCAP_BASES:
        return False
    if run in _TEXT_SELECTOR_RUNS:
        return True
    if run not in _TEXT_JOINER_RUNS or end >= len(text) or not _is_text_neighbor(text[end]):
        return False
    # A joiner between two ASCII characters is never text (`.e` U+200C `nv`, per-letter ASCII steganography).
    return not (prev.isascii() and text[end].isascii())


def has_disallowed_invisible_unicode(value: object) -> bool:
    """
    Like `has_invisible_unicode`, but let the joiners and selectors that ordinary text uses stand inside a word.

    For `MCPGateway` `tools/call` argument values only. In string values, one ZWNJ or ZWJ between two visible
    characters (not both ASCII), and one VS15/VS16 right after a non-ASCII character or a keycap base (`#`, `*`,
    `0`-`9`), are allowed: they occur in everyday emoji and in Persian, Hindi and other scripts. Any other invisible
    codepoint, a longer run, or a neighbour that is whitespace or a control character is disallowed. Dict keys are
    checked strictly with `has_invisible_unicode`. Emoji tag sequences (subdivision flags) use Unicode Tags and stay
    disallowed.
    """
    stack: list[object] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if node.isascii():
                continue
            for match in _invisible_run_re().finditer(node):
                if not _is_text_invisible_run(node, match.start(), match.end()):
                    return True
        elif isinstance(node, list | tuple):
            stack.extend(node)
        elif isinstance(node, dict):
            for k, v in node.items():
                if has_invisible_unicode(k if isinstance(k, str) else str(k)):
                    return True
                stack.append(v)
    return False


MAX_NORMALIZE_DEPTH = 128


def normalize_value(value: JsonValue, _depth: int = 0) -> JsonValue:
    """
    Validate and normalize strict JSON data for canonical serialization within `MAX_NORMALIZE_DEPTH`.

    - Strings are stripped of invisible characters and NFKC-normalized.
    - Booleans remain distinct from integers.
    - Finite floats canonicalize `-0.0` to `0.0`; NaN/Inf fail closed with `ValueError`.
    - Dict keys are normalized; collisions after NFKC/stripping fail closed with `ValueError`.
    """
    if _depth > MAX_NORMALIZE_DEPTH:
        raise ValueError(f"JSON nesting depth exceeds maximum allowed depth of {MAX_NORMALIZE_DEPTH}.")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float values (NaN/Inf) are forbidden.")
        return 0.0 if value == 0.0 else value
    if isinstance(value, str):
        return normalize_str(value)
    if isinstance(value, list):
        return [normalize_value(item, _depth + 1) for item in value]
    if isinstance(value, dict):
        out: dict[str, JsonValue] = {}
        for raw_key, raw_val in value.items():
            if not isinstance(raw_key, str):
                raise TypeError(f"JSON object keys must be strings, got {type(raw_key).__name__}.")
            norm_key = normalize_str(raw_key)
            if norm_key in out:
                raise ValueError(f"Canonical key collision after Unicode normalization: {norm_key!r}")
            out[norm_key] = normalize_value(raw_val, _depth + 1)
        return out
    raise TypeError(f"Unsupported non-JSON value type: {type(value).__name__}")


def canonical_json_bytes(obj: JsonValue) -> bytes:
    """
    Normalize `obj` (NFKC + invisible stripping) and encode canonical UTF-8 JSON bytes.

    Uses `json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`.
    """
    normalized = normalize_value(obj)
    serialized = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return serialized.encode("utf-8")


def sha256_canonical(obj: JsonValue) -> str:
    """Return the lowercase hex SHA-256 digest of `canonical_json_bytes(obj)`."""
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def _validate_strict_json(value: JsonValue) -> None:
    stack: list[JsonValue] = [value]
    while stack:
        node = stack.pop()
        if node is None or isinstance(node, bool | int | str):
            continue
        if isinstance(node, float):
            if not math.isfinite(node):
                raise ValueError("Non-finite float values (NaN/Inf) are forbidden.")
            continue
        if isinstance(node, list):
            stack.extend(node)
            continue
        if isinstance(node, dict):
            for key, item in node.items():
                if not isinstance(key, str):
                    raise TypeError(f"JSON object keys must be strings, got {type(key).__name__}.")
                stack.append(item)
            continue
        raise TypeError(f"Unsupported non-JSON value type: {type(node).__name__}")


def exact_json_bytes(obj: JsonValue) -> bytes:
    """
    Encode `obj` as sorted-key UTF-8 JSON WITHOUT Unicode normalization or invisible-character stripping.

    Use this for anything that must describe the bytes actually forwarded: AgBOM pins, request/response artifact
    hashes, and payload size caps. Normalizing first would let two different payloads (one carrying hidden or
    compatibility characters) share a hash or slip under a size cap. Lone surrogates fail with `ValueError`.
    """
    _validate_strict_json(obj)
    serialized = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return serialized.encode("utf-8")


def sha256_exact(obj: JsonValue) -> str:
    """Return the lowercase hex SHA-256 digest of `exact_json_bytes(obj)`."""
    return hashlib.sha256(exact_json_bytes(obj)).hexdigest()


def _to_json_value(raw: object) -> JsonValue:
    """Iteratively validate and copy an untyped JSON-compatible tree into typed `JsonValue`."""
    if raw is None or isinstance(raw, bool | int | float | str):
        return raw

    if isinstance(raw, list):
        root_list: list[JsonValue] = []
        work: list[tuple[list[JsonValue] | None, JsonObject | None, str | None, object]] = [
            (root_list, None, None, item) for item in reversed(raw)
        ]
        root: JsonValue = root_list
    elif isinstance(raw, dict):
        root_dict: JsonObject = {}
        work = []
        for raw_key, raw_val in reversed(list(raw.items())):
            if not isinstance(raw_key, str):
                raise TypeError(f"JSON object keys must be strings, got {type(raw_key).__name__}.")
            work.append((None, root_dict, raw_key, raw_val))
        root = root_dict
    else:
        raise TypeError(f"Unsupported non-JSON value type: {type(raw).__name__}")

    while work:
        dest_list, dest_dict, key, node = work.pop()
        converted: JsonValue
        if node is None or isinstance(node, bool | int | float | str):
            converted = node
        elif isinstance(node, list):
            child_list: list[JsonValue] = []
            converted = child_list
            for item in reversed(node):
                work.append((child_list, None, None, item))
        elif isinstance(node, dict):
            child_dict: JsonObject = {}
            converted = child_dict
            for raw_key, raw_val in reversed(list(node.items())):
                if not isinstance(raw_key, str):
                    raise TypeError(f"JSON object keys must be strings, got {type(raw_key).__name__}.")
                work.append((None, child_dict, raw_key, raw_val))
        else:
            raise TypeError(f"Unsupported non-JSON value type: {type(node).__name__}")

        if dest_list is not None:
            dest_list.append(converted)
        elif dest_dict is not None and key is not None:
            dest_dict[key] = converted

    return root


def as_json_object(obj: object) -> JsonObject:
    """Validate and copy an untyped mapping into a strictly typed `JsonObject` without `typing.cast`."""
    if not isinstance(obj, dict):
        raise TypeError(f"Expected JSON object (dict), got {type(obj).__name__}.")
    result = _to_json_value(obj)
    if not isinstance(result, dict):
        raise TypeError(f"Expected JSON object (dict), got {type(result).__name__}.")
    return result
