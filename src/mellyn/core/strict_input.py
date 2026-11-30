"""Strict parsing of untrusted JSON bodies and HTTP `Content-Length` values (stdlib-only).

One copy shared by the HTTP authorizer (`mellyn.api`), the approval server and relay (`mellyn.approvals`,
`mellyn.approval_relay`), and the Streamable HTTP downstream client (`mellyn.http_downstream`), so the three
parse the same bytes the same way.
"""

from __future__ import annotations

import json
import re
from typing import Any

# RFC 9110: Content-Length = 1*DIGIT, ASCII digits only. `int()` alone would also accept "+16", "1_6",
# surrounding whitespace, and non-ASCII digits such as "١٦", which other HTTP parsers read differently.
_CONTENT_LENGTH_RE = re.compile(r"[0-9]{1,18}")

# Deepest array/object nesting accepted. The parser's own limit depends on the Python version (3.14 accepts far
# deeper documents than 3.12), so an explicit cap keeps the result the same everywhere and keeps pathological
# documents away from json and pydantic. It is above the gateway scanner's 64-level nesting rule.
MAX_JSON_DEPTH = 128


class StrictJsonError(ValueError):
    """Well-formed JSON using a forbidden construct (duplicate key, NaN/Infinity, overlong integer, deep nesting)."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise StrictJsonError(f"Duplicate JSON key {key!r} is forbidden.")
        out[key] = value
    return out


def _reject_constant(token: str) -> Any:
    raise StrictJsonError(f"Non-standard JSON constant is forbidden: {token!r}.")


_INF = float("inf")
_POSSIBLE_SURROGATE = re.compile(r"\\u[dD]|[\ud800-\udfff]")


def _check_unicode_strings(value: Any) -> None:
    """Decoded keys and values must be encodable on the UTF-8 wire."""
    if isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, dict):
        for key, item in value.items():
            key.encode("utf-8")
            _check_unicode_strings(item)
    elif isinstance(value, list):
        for item in value:
            _check_unicode_strings(item)


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if value != value or value == _INF or value == -_INF:
        raise StrictJsonError(f"Non-finite JSON number is forbidden: {token!r}.")
    return value


def _check_depth(text: str, max_depth: int) -> None:
    if text.count("[") + text.count("{") <= max_depth:
        return  # cannot nest deeper than the total number of openers (O(N) fast path in C)
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > max_depth:
                raise StrictJsonError(f"JSON nesting is deeper than {max_depth} levels.")
        elif char in "]}" and depth > 0:
            depth -= 1


def strict_json_loads(raw: str | bytes, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Parse JSON, rejecting duplicate keys, lone surrogates, non-finite numbers, overlong integers and deep nesting.

    Raises `StrictJsonError` for those, `json.JSONDecodeError` for malformed JSON, and `UnicodeDecodeError` for
    bytes that are not UTF-8. All three are `ValueError` subclasses.
    """
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    _check_depth(text, max_depth)
    try:
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
        )
        # json.loads combines valid escaped surrogate pairs. Check decoded values so a literal
        # backslash followed by "ud800", or a valid pair, still round-trips.
        if _POSSIBLE_SURROGATE.search(text):
            _check_unicode_strings(value)
        return value
    except UnicodeEncodeError:
        raise StrictJsonError("JSON strings cannot contain unpaired surrogate code points.") from None
    except RecursionError:
        raise StrictJsonError("JSON nesting is too deep.") from None
    except (StrictJsonError, json.JSONDecodeError):
        raise
    except ValueError:
        # An integer literal longer than `sys.get_int_max_str_digits()` (4300 by default) makes json raise a bare
        # ValueError. Callers catch the three documented types, so without this a long digit run fails as a 500.
        raise StrictJsonError("JSON integer literal has too many digits.") from None


def parse_content_length(raw: str | bytes) -> int | None:
    """Return the value of one `Content-Length` header, or None unless it is plain ASCII digits."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("ascii")
        except UnicodeDecodeError:
            return None
    value = raw.strip(" \t")
    if not _CONTENT_LENGTH_RE.fullmatch(value):
        return None
    return int(value)


__all__ = [
    "MAX_JSON_DEPTH",
    "StrictJsonError",
    "parse_content_length",
    "strict_json_loads",
]
