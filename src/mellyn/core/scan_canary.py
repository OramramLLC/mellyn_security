"""
Stdlib canary detection, obfuscation/encoding normalization, redaction, and split-JSON extraction.

Imports ONLY the Python standard library, `mellyn.core.normalize`, and `mellyn.core.scan_text`.
"""

from __future__ import annotations

import base64
import functools
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from mellyn.core.normalize import normalize_str
from mellyn.core.scan_text import (
    _B64_CANDIDATE_RE,
    _DELIMITED_HEX_CANDIDATE_RE,
    _HEX_ALPHABET,
    _HEX_CANDIDATE_RE,
    _INVISIBLE_UNICODE_RE,
    _NON_ALNUM_RE,
    _SPLIT_SCAN_CHUNK_CHARS,
    _SPLIT_VIEW_WINDOW_CHARS,
    SPLIT_COVERAGE_MIN_CANARY_CHARS,
    _b64_token_texts,
    _hex_token_texts,
    unescape_text,
)


def _compile_obfuscated_canary_regex(norm_canary: str) -> re.Pattern[str]:
    if not norm_canary:
        return re.compile("$^")
    gap = f"{_INVISIBLE_UNICODE_RE.pattern}*"
    return re.compile(gap.join(re.escape(ch) for ch in norm_canary), re.IGNORECASE)


@dataclass(frozen=True)
class _CanarySignature:
    norm_canary: str
    folded: str
    obfuscated_re: re.Pattern[str]
    reversed_folded: str | None
    hex_lower: str | None
    hex_reversed: str | None
    delimited_hex_re: re.Pattern[str] | None
    ox_hex_re: re.Pattern[str] | None
    decimal_re: re.Pattern[str] | None
    b64_slices: tuple[str, ...]
    b64_reversed_slices: tuple[str, ...]
    b32_slices: tuple[str, ...]
    alnum_skeleton: str | None


@functools.lru_cache(maxsize=256)
def _canary_signature(norm_canary: str) -> _CanarySignature:
    folded = norm_canary.casefold()
    raw_bytes = norm_canary.encode("utf-8")
    hex_lower = raw_bytes.hex() if len(raw_bytes) >= 6 else None
    hex_reversed = hex_lower[::-1] if (hex_lower is not None and len(norm_canary) >= 8) else None
    delimited_hex_re = (
        re.compile(r"[:\-\s]+".join(f"{b:02x}" for b in raw_bytes), re.IGNORECASE) if len(norm_canary) >= 8 else None
    )
    ox_hex_re = (
        re.compile(r"[\s,]+".join(f"0x{b:02x}" for b in raw_bytes), re.IGNORECASE) if len(norm_canary) >= 8 else None
    )
    decimal_re = (
        re.compile(r"(?<!\d)" + r"[\s,;]+".join(str(b) for b in raw_bytes) + r"(?!\d)")
        if len(norm_canary) >= 8
        else None
    )
    b64_slices: list[str] = []
    seen_b64: set[str] = set()
    for enc_fn in (base64.b64encode, base64.urlsafe_b64encode):
        for offset in (0, 1, 2):
            padded = (b"\x00" * offset) + raw_bytes
            unpadded = enc_fn(padded).decode("ascii").rstrip("=")
            lead = 0 if offset == 0 else (2 if offset == 1 else 3)
            trail = 0 if (len(padded) % 3 == 0) else 1
            end = len(unpadded) - trail if trail else len(unpadded)
            inv = unpadded[lead:end]
            if len(inv) >= 12 and inv not in seen_b64:
                seen_b64.add(inv)
                b64_slices.append(inv)
    b64_reversed_slices = tuple(sl[::-1] for sl in b64_slices)

    b32_slices: list[str] = []
    seen_b32: set[str] = set()
    for offset in (0, 1, 2, 3, 4):
        padded = (b"\x00" * offset) + raw_bytes
        unpadded = base64.b32encode(padded).decode("ascii").rstrip("=")
        lead = (offset * 8 + 4) // 5
        trail = 0 if (len(padded) % 5 == 0) else 1
        end = len(unpadded) - trail if trail else len(unpadded)
        inv = unpadded[lead:end]
        if len(inv) >= 12 and inv not in seen_b32:
            seen_b32.add(inv)
            b32_slices.append(inv)

    skel = _NON_ALNUM_RE.sub("", norm_canary).casefold()
    alnum_skeleton = skel if (len(norm_canary) >= 8 and len(skel) >= 8) else None
    return _CanarySignature(
        norm_canary=norm_canary,
        folded=folded,
        obfuscated_re=_compile_obfuscated_canary_regex(norm_canary),
        reversed_folded=norm_canary[::-1].casefold() if len(norm_canary) >= 8 else None,
        hex_lower=hex_lower,
        hex_reversed=hex_reversed,
        delimited_hex_re=delimited_hex_re,
        ox_hex_re=ox_hex_re,
        decimal_re=decimal_re,
        b64_slices=tuple(b64_slices),
        b64_reversed_slices=b64_reversed_slices,
        b32_slices=tuple(b32_slices),
        alnum_skeleton=alnum_skeleton,
    )


def _match_plain_forms(norm_folded: str, sig: _CanarySignature) -> bool:
    if len(norm_folded) >= len(sig.folded) and sig.folded in norm_folded:
        return True
    if (
        sig.reversed_folded is not None
        and len(norm_folded) >= len(sig.reversed_folded)
        and sig.reversed_folded in norm_folded
    ):
        return True
    if sig.alnum_skeleton is not None and len(norm_folded) >= len(sig.alnum_skeleton):
        if sig.alnum_skeleton in _NON_ALNUM_RE.sub("", norm_folded):
            return True
    return False


def _canary_present_plain(norm: str, sig: _CanarySignature, *, check_percent: bool) -> bool:
    if _match_plain_forms(norm.casefold(), sig):
        return True
    if check_percent and "%" in norm:
        u1 = normalize_str(unquote(norm))
        if _match_plain_forms(u1.casefold(), sig):
            return True
        if "%" in u1:
            u2 = normalize_str(unquote(u1))
            if _match_plain_forms(u2.casefold(), sig):
                return True
    return False


def _decoded_contains_canary(decoded: str, sig: _CanarySignature, depth: int) -> bool:
    """Check decoded text; one more decoding layer is tried so Base64-of-hex and double Base64 are caught."""
    if not decoded:
        return False
    norm = normalize_str(decoded)
    if depth >= 1:
        return _canary_present_plain(norm, sig, check_percent=True)
    return _canary_present_in_variant(norm, sig, _depth=depth + 1)


def _has_encoded_canary_slices(text: str, folded: str, sig: _CanarySignature) -> bool:
    if sig.hex_lower is not None and len(text) >= len(sig.hex_lower) and sig.hex_lower in folded:
        return True
    if sig.hex_reversed is not None and len(text) >= len(sig.hex_reversed) and sig.hex_reversed in folded:
        return True
    if len(text) >= 12:
        if any(sl in text for sl in sig.b64_slices) or any(sl in text for sl in sig.b64_reversed_slices):
            return True
        if sig.b32_slices and any(sl in text.upper() for sl in sig.b32_slices):
            return True
    return False


def _canary_present_in_variant(norm: str, sig: _CanarySignature, *, _depth: int = 0) -> bool:
    norm_folded = norm.casefold()
    if _match_plain_forms(norm_folded, sig):
        return True
    if _depth > 0 and "%" in norm and _canary_present_plain(norm, sig, check_percent=True):
        return True

    norm_len = len(norm)
    if _has_encoded_canary_slices(norm, norm_folded, sig):
        return True
    if sig.delimited_hex_re is not None and norm_len >= 23 and sig.delimited_hex_re.search(norm) is not None:
        return True
    if (
        sig.ox_hex_re is not None
        and norm_len >= 39
        and ("0x" in norm_folded)
        and sig.ox_hex_re.search(norm) is not None
    ):
        return True
    if sig.decimal_re is not None and norm_len >= 15 and sig.decimal_re.search(norm) is not None:
        return True

    if any(ch.isspace() for ch in norm):
        compact_ws = "".join(norm.split())
        if _has_encoded_canary_slices(compact_ws, compact_ws.casefold(), sig):
            return True

    if norm_len >= 16:
        for m in _HEX_CANDIDATE_RE.finditer(norm):
            if any(_decoded_contains_canary(dec, sig, _depth) for dec in _hex_token_texts(m.group(0))):
                return True

    if norm_len >= 23:
        for m in _DELIMITED_HEX_CANDIDATE_RE.finditer(norm):
            if any(_decoded_contains_canary(dec, sig, _depth) for dec in _hex_token_texts(m.group(0))):
                return True

    if norm_len >= 16:
        for m in _B64_CANDIDATE_RE.finditer(norm):
            decoded_iter = _b64_token_texts(m.group(0), min_shifted_len=12)
            if any(_decoded_contains_canary(dec, sig, _depth) for dec in decoded_iter):
                return True

    return False


def _canary_present_with_sig(norm: str, sig: _CanarySignature) -> bool:
    if _canary_present_in_variant(norm, sig):
        return True
    if "%" in norm:
        u1 = normalize_str(unquote(norm))
        if _canary_present_in_variant(u1, sig):
            return True
        if "%" in u1 and _canary_present_in_variant(normalize_str(unquote(u1)), sig):
            return True
    if "\\" in norm:
        unescaped = unescape_text(norm)
        if unescaped is not None and _canary_present_in_variant(normalize_str(unescaped), sig):
            return True
    return False


@functools.lru_cache(maxsize=256)
def _normalized_canary(canary: str) -> str:
    return normalize_str(canary)


def canary_present(text: str, canary: str) -> bool:
    """
    Detect raw, NFKC/invisible-obfuscated, percent-encoded (1x/2x), escape-decoded, reversed,
    punctuation/alnum-skeleton interleaved, hex (contiguous/delimited/0x/reversed), decimal,
    Base32, and Base64/Base64url canary forms inside `text`.
    """
    norm_canary = _normalized_canary(canary)
    if not norm_canary:
        return False
    sig = _canary_signature(norm_canary)
    norm = normalize_str(text)
    return _canary_present_with_sig(norm, sig)


canary_present_in_text = canary_present


def _redact_canary_with_norm(text: str, norm_text: str, canary: str) -> tuple[str, bool]:
    if not canary:
        return text, False
    norm_canary = _normalized_canary(canary)
    raw_in = canary in text
    if not raw_in and not norm_canary:
        return text, False
    sig = _canary_signature(norm_canary) if norm_canary else None
    matched = raw_in or (sig is not None and _canary_present_with_sig(norm_text, sig))
    if not matched:
        return text, False
    sanitized = text.replace(canary, "[REDACTED_CANARY]")
    if sig is not None:
        sanitized = sig.obfuscated_re.sub("[REDACTED_CANARY]", sanitized)
        norm_after = normalize_str(sanitized)
        if canary in sanitized or _canary_present_with_sig(norm_after, sig):
            sanitized = "[REDACTED_CANARY]"
    return sanitized, True


def redact_canary_in_text(text: str, canary: str) -> tuple[str, bool]:
    """Detect and redact any plain, obfuscated, reversed, interleaved, or encoded occurrence of `canary`."""
    return _redact_canary_with_norm(text, normalize_str(text), canary)


def redact_canaries_in_text(text: str, canary_tokens: Sequence[str]) -> str:
    """Redact any raw, invisible-obfuscated, or encoded occurrence of `canary_tokens`."""
    sanitized = text
    for canary in canary_tokens:
        if canary:
            sanitized, _ = redact_canary_in_text(sanitized, canary)
    return sanitized


def _iter_json_strings(value: Any) -> Iterator[str]:
    """Yield every dict key and string value inside `value` iteratively."""
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            yield node
        elif isinstance(node, list | tuple):
            stack.extend(reversed(node))
        elif isinstance(node, dict):
            for k, v in reversed(list(node.items())):
                stack.append(v)
                stack.append(k if isinstance(k, str) else str(k))


def _extract_split_views_and_pieces(
    value: Any, *, max_chars: int | None = 131_072
) -> tuple[tuple[str, int], tuple[str, int], tuple[str, int], list[str], int]:
    val_parts: list[str] = []
    key_parts: list[str] = []
    both_parts: list[str] = []
    norm_pieces: list[str] = []
    val_count = key_count = both_count = total_norm_chars = 0
    budget = [max_chars, max_chars, max_chars] if max_chars is not None else None

    def _append(parts: list[str], idx: int, piece: str) -> None:
        if not piece:
            return
        if budget is None:
            parts.append(piece)
            return
        if budget[idx] <= 0:
            return
        if len(piece) > budget[idx]:
            parts.append(piece[: budget[idx]])
            budget[idx] = 0
        else:
            parts.append(piece)
            budget[idx] -= len(piece)

    stack: list[tuple[Any, bool]] = [(value, False)]
    while stack:
        node, is_key = stack.pop()
        if isinstance(node, str):
            if not node:
                continue
            norm = normalize_str(node)
            if norm:
                norm_pieces.append(norm)
                total_norm_chars += len(norm)
            both_count += 1
            if is_key:
                key_count += 1
                _append(key_parts, 1, node)
            else:
                val_count += 1
                _append(val_parts, 0, node)
            _append(both_parts, 2, node)
        elif isinstance(node, list | tuple):
            for item in reversed(node):
                stack.append((item, False))
        elif isinstance(node, dict):
            for k, v in reversed(list(node.items())):
                stack.append((v, False))
                stack.append((k if isinstance(k, str) else str(k), True))

    return (
        ("".join(val_parts), val_count),
        ("".join(key_parts), key_count),
        ("".join(both_parts), both_count),
        norm_pieces,
        total_norm_chars,
    )


def extract_split_canary_views(value: Any, *, max_chars: int = 131_072) -> tuple[str, str, str]:
    """
    Extract contiguous `(values_only, keys_only, keys_and_values)` views from nested containers iteratively
    in bounded O(n) time to detect canary tokens split across adjacent list/tuple/dict fields.
    """
    (val_view, _), (key_view, _), (both_view, _), _, _ = _extract_split_views_and_pieces(value, max_chars=max_chars)
    return val_view, key_view, both_view


def split_fragment_length(norm_canary: str) -> int:
    """Shortest canary piece the order-free split check looks for: 7 characters for hex-only canaries, else 5."""
    return 7 if set(norm_canary.casefold()) <= _HEX_ALPHABET else 5


def _split_fragments_from_normalized(norm_pieces: Sequence[str], norm_canary: str) -> bool:
    folded = norm_canary.casefold()
    k = split_fragment_length(norm_canary)
    if len(folded) < k:
        return False
    windows = {folded[i : i + k] for i in range(len(folded) - k + 1)}
    pending = set(windows)
    chunk: list[str] = []
    chunk_chars = 0

    def _flush() -> None:
        text = "\x00".join(chunk)
        for w in [w for w in pending if w in text]:
            pending.discard(w)

    for piece in norm_pieces:
        folded_piece = piece.casefold()
        if not folded_piece:
            continue
        chunk.append(folded_piece)
        chunk_chars += len(folded_piece)
        if chunk_chars >= _SPLIT_SCAN_CHUNK_CHARS:
            _flush()
            chunk.clear()
            chunk_chars = 0
            if not pending:
                break
    if chunk and pending:
        _flush()

    found = windows - pending
    covered = [False] * len(folded)
    for i in range(len(folded) - k + 1):
        if folded[i : i + k] in found:
            covered[i : i + k] = [True] * k
    return all(covered)


def _split_fragments_cover_canary(value: Any, norm_canary: str) -> bool:
    """
    True when every character of the canary lies inside some fragment (of at least `split_fragment_length` chars)
    found in one of the strings in `value`, regardless of piece order, interleaving, or padding size.
    """
    norm_pieces = [n for s in _iter_json_strings(value) if (n := normalize_str(s))]
    return _split_fragments_from_normalized(norm_pieces, norm_canary)


def _view_has_canary(view: str, canary: str, *, overlap_chars: int) -> bool:
    if len(view) <= _SPLIT_VIEW_WINDOW_CHARS:
        return canary_present(view, canary)
    step = max(1, _SPLIT_VIEW_WINDOW_CHARS - overlap_chars)
    for start in range(0, len(view), step):
        window = view[start : start + _SPLIT_VIEW_WINDOW_CHARS]
        if canary_present(window, canary):
            return True
        if start + _SPLIT_VIEW_WINDOW_CHARS >= len(view):
            break
    return False


def _canary_present_in_json_extracted(
    canary: str,
    *,
    val_view_info: tuple[str, int],
    key_view_info: tuple[str, int],
    both_view_info: tuple[str, int],
    norm_pieces: Sequence[str],
    total_norm_chars: int,
    include_single_piece_views: bool,
) -> bool:
    norm_canary = _normalized_canary(canary)
    if len(norm_canary) < 8:
        return False
    min_count = 1 if include_single_piece_views else 2
    candidate_views = dict.fromkeys(
        view for view, count in (val_view_info, key_view_info, both_view_info) if view and count >= min_count
    )
    overlap_chars = max(2_048, 8 * len(norm_canary))
    if any(_view_has_canary(view, canary, overlap_chars=overlap_chars) for view in candidate_views):
        return True
    return (
        len(norm_canary) >= SPLIT_COVERAGE_MIN_CANARY_CHARS
        and total_norm_chars >= len(norm_canary)
        and _split_fragments_from_normalized(norm_pieces, norm_canary)
    )


def canary_present_in_json(value: Any, canary: str) -> bool:
    """
    Detect a canary split across the strings of a list/tuple/dict.

    A `>= 8`-char canary is found when its pieces sit in adjacent entries across any supported encoding;
    a `>= 16`-char canary is also found via order-free k-gram fragment coverage.
    """
    if not isinstance(value, list | tuple | dict) or not canary:
        return False
    norm_canary = _normalized_canary(canary)
    if len(norm_canary) < 8:
        return False
    val_info, key_info, both_info, norm_pieces, total_norm_chars = _extract_split_views_and_pieces(
        value, max_chars=None
    )
    return _canary_present_in_json_extracted(
        canary,
        val_view_info=val_info,
        key_view_info=key_info,
        both_view_info=both_info,
        norm_pieces=norm_pieces,
        total_norm_chars=total_norm_chars,
        include_single_piece_views=True,
    )
