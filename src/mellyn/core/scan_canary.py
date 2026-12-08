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

_WHITESPACE_RE = re.compile(r"\s")
_PERCENT_ESCAPE_RE = re.compile(r"%[0-9A-Fa-f]{2}")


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


class _PreparedPlain:
    """Normalized string with cached casefold, lazy alnum-skeleton, and lazy 1x/2x percent-decoded views."""

    __slots__ = ("norm", "norm_len", "folded", "_alnum_folded", "_percent_computed", "_u1", "_u2")

    def __init__(self, norm: str) -> None:
        self.norm = norm
        self.norm_len = len(norm)
        self.folded = norm.casefold()
        self._alnum_folded: str | None = None
        self._percent_computed = False
        self._u1: _PreparedPlain | None = None
        self._u2: _PreparedPlain | None = None

    def alnum_folded(self) -> str:
        if self._alnum_folded is None:
            self._alnum_folded = _NON_ALNUM_RE.sub("", self.folded)
        return self._alnum_folded

    def matches_plain(self, sig: _CanarySignature) -> bool:
        folded = self.folded
        if len(folded) >= len(sig.folded) and sig.folded in folded:
            return True
        if (
            sig.reversed_folded is not None
            and len(folded) >= len(sig.reversed_folded)
            and sig.reversed_folded in folded
        ):
            return True
        if sig.alnum_skeleton is not None and len(folded) >= len(sig.alnum_skeleton):
            if sig.alnum_skeleton in self.alnum_folded():
                return True
        return False

    def matches_plain_with_percent(self, sig: _CanarySignature) -> bool:
        if self.matches_plain(sig):
            return True
        if not self._percent_computed:
            self._percent_computed = True
            if _PERCENT_ESCAPE_RE.search(self.norm) is not None:
                u1_str = normalize_str(unquote(self.norm))
                if u1_str != self.norm:
                    self._u1 = _PreparedPlain(u1_str)
                    if _PERCENT_ESCAPE_RE.search(u1_str) is not None:
                        u2_str = normalize_str(unquote(u1_str))
                        if u2_str != u1_str:
                            self._u2 = _PreparedPlain(u2_str)
        if self._u1 is not None and self._u1.matches_plain(sig):
            return True
        if self._u2 is not None and self._u2.matches_plain(sig):
            return True
        return False


class _PreparedVariant:
    """Lazy, reusable decoded/normalized view of one text variant shared across any number of canaries."""

    __slots__ = (
        "norm",
        "depth",
        "norm_len",
        "plain",
        "has_ox",
        "_upper",
        "_ws_computed",
        "_compact_ws",
        "_compact_ws_folded",
        "_compact_ws_upper",
        "_hex_children",
        "_delim_hex_children",
        "_b64_children",
    )

    def __init__(self, norm: str, *, depth: int = 0) -> None:
        self.norm = norm
        self.depth = depth
        self.norm_len = len(norm)
        self.plain = _PreparedPlain(norm)
        self.has_ox = self.norm_len >= 39 and ("0x" in self.plain.folded)
        self._upper: str | None = None
        self._ws_computed = False
        self._compact_ws: str | None = None
        self._compact_ws_folded: str | None = None
        self._compact_ws_upper: str | None = None
        self._hex_children: tuple[_PreparedVariant | _PreparedPlain, ...] | None = None
        self._delim_hex_children: tuple[_PreparedVariant | _PreparedPlain, ...] | None = None
        self._b64_children: tuple[_PreparedVariant | _PreparedPlain, ...] | None = None

    def _get_upper(self) -> str:
        if self._upper is None:
            self._upper = self.norm.upper()
        return self._upper

    def _ensure_ws(self) -> None:
        if self._ws_computed:
            return
        self._ws_computed = True
        if _WHITESPACE_RE.search(self.norm) is not None:
            compact = "".join(self.norm.split())
            self._compact_ws = compact
            self._compact_ws_folded = compact.casefold()
            self._compact_ws_upper = compact.upper() if len(compact) >= 12 else None

    def _wrap_decoded(self, raw_decoded_iter: Iterator[str]) -> list[_PreparedVariant | _PreparedPlain]:
        nodes: list[_PreparedVariant | _PreparedPlain] = []
        seen: set[str] = set()
        for dec in raw_decoded_iter:
            if not dec:
                continue
            dec_norm = normalize_str(dec)
            if not dec_norm or dec_norm in seen:
                continue
            seen.add(dec_norm)
            if self.depth >= 1:
                nodes.append(_PreparedPlain(dec_norm))
            else:
                nodes.append(_PreparedVariant(dec_norm, depth=self.depth + 1))
        return nodes

    def _get_hex_children(self) -> tuple[_PreparedVariant | _PreparedPlain, ...]:
        if self._hex_children is None:
            nodes: list[_PreparedVariant | _PreparedPlain] = []
            seen: set[str] = set()
            for m in _HEX_CANDIDATE_RE.finditer(self.norm):
                for child in self._wrap_decoded(_hex_token_texts(m.group(0))):
                    if child.norm not in seen:
                        seen.add(child.norm)
                        nodes.append(child)
            self._hex_children = tuple(nodes)
        return self._hex_children

    def _get_delim_hex_children(self) -> tuple[_PreparedVariant | _PreparedPlain, ...]:
        if self._delim_hex_children is None:
            nodes: list[_PreparedVariant | _PreparedPlain] = []
            seen: set[str] = set()
            for m in _DELIMITED_HEX_CANDIDATE_RE.finditer(self.norm):
                for child in self._wrap_decoded(_hex_token_texts(m.group(0))):
                    if child.norm not in seen:
                        seen.add(child.norm)
                        nodes.append(child)
            self._delim_hex_children = tuple(nodes)
        return self._delim_hex_children

    def _get_b64_children(self) -> tuple[_PreparedVariant | _PreparedPlain, ...]:
        if self._b64_children is None:
            nodes: list[_PreparedVariant | _PreparedPlain] = []
            seen: set[str] = set()
            for m in _B64_CANDIDATE_RE.finditer(self.norm):
                for child in self._wrap_decoded(_b64_token_texts(m.group(0), min_shifted_len=12)):
                    if child.norm not in seen:
                        seen.add(child.norm)
                        nodes.append(child)
            self._b64_children = tuple(nodes)
        return self._b64_children

    def _has_encoded_slices(self, text: str, folded: str, sig: _CanarySignature, *, get_upper: str | None) -> bool:
        if sig.hex_lower is not None and len(text) >= len(sig.hex_lower) and sig.hex_lower in folded:
            return True
        if sig.hex_reversed is not None and len(text) >= len(sig.hex_reversed) and sig.hex_reversed in folded:
            return True
        if len(text) >= 12:
            if any(sl in text for sl in sig.b64_slices) or any(sl in text for sl in sig.b64_reversed_slices):
                return True
            if sig.b32_slices:
                upper_text = get_upper if get_upper is not None else text.upper()
                if any(sl in upper_text for sl in sig.b32_slices):
                    return True
        return False

    def _matches_child(self, child: _PreparedVariant | _PreparedPlain, sig: _CanarySignature) -> bool:
        if isinstance(child, _PreparedPlain):
            return child.matches_plain_with_percent(sig)
        return child.matches(sig)

    def matches(self, sig: _CanarySignature) -> bool:
        if self.plain.matches_plain(sig):
            return True
        if self.depth > 0 and self.plain.matches_plain_with_percent(sig):
            return True

        norm = self.norm
        norm_len = self.norm_len
        if norm_len >= 12 and sig.b32_slices:
            upper_val: str | None = self._get_upper()
        else:
            upper_val = None
        if self._has_encoded_slices(norm, self.plain.folded, sig, get_upper=upper_val):
            return True
        if sig.delimited_hex_re is not None and norm_len >= 23 and sig.delimited_hex_re.search(norm) is not None:
            return True
        if sig.ox_hex_re is not None and self.has_ox and sig.ox_hex_re.search(norm) is not None:
            return True
        if sig.decimal_re is not None and norm_len >= 15 and sig.decimal_re.search(norm) is not None:
            return True

        self._ensure_ws()
        if (
            self._compact_ws is not None
            and self._compact_ws_folded is not None
            and self._has_encoded_slices(
                self._compact_ws,
                self._compact_ws_folded,
                sig,
                get_upper=self._compact_ws_upper,
            )
        ):
            return True

        if norm_len >= 16:
            for child in self._get_hex_children():
                if self._matches_child(child, sig):
                    return True

        if norm_len >= 23:
            for child in self._get_delim_hex_children():
                if self._matches_child(child, sig):
                    return True

        if norm_len >= 16:
            for child in self._get_b64_children():
                if self._matches_child(child, sig):
                    return True

        return False


class _PreparedCanaryText:
    """Normalized text plus lazy percent/escape/encoded views cached across all configured canaries."""

    __slots__ = ("norm", "base", "_percent_computed", "_u1", "_u2", "_unescaped_computed", "_unescaped")

    def __init__(self, norm: str) -> None:
        self.norm = norm
        self.base = _PreparedVariant(norm, depth=0)
        self._percent_computed = False
        self._u1: _PreparedVariant | None = None
        self._u2: _PreparedVariant | None = None
        self._unescaped_computed = False
        self._unescaped: _PreparedVariant | None = None

    def matches(self, sig: _CanarySignature) -> bool:
        if self.base.matches(sig):
            return True

        if not self._percent_computed:
            self._percent_computed = True
            if _PERCENT_ESCAPE_RE.search(self.norm) is not None:
                u1_str = normalize_str(unquote(self.norm))
                if u1_str != self.norm:
                    self._u1 = _PreparedVariant(u1_str, depth=0)
                    if _PERCENT_ESCAPE_RE.search(u1_str) is not None:
                        u2_str = normalize_str(unquote(u1_str))
                        if u2_str != u1_str:
                            self._u2 = _PreparedVariant(u2_str, depth=0)

        if self._u1 is not None and self._u1.matches(sig):
            return True
        if self._u2 is not None and self._u2.matches(sig):
            return True

        if not self._unescaped_computed:
            self._unescaped_computed = True
            if "\\" in self.norm:
                unescaped = unescape_text(self.norm)
                if unescaped is not None:
                    unescaped_norm = normalize_str(unescaped)
                    if unescaped_norm != self.norm:
                        self._unescaped = _PreparedVariant(unescaped_norm, depth=0)

        if self._unescaped is not None and self._unescaped.matches(sig):
            return True
        return False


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
    plain = _PreparedPlain(norm)
    return plain.matches_plain_with_percent(sig) if check_percent else plain.matches_plain(sig)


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
    return _PreparedVariant(norm, depth=_depth).matches(sig)


def _canary_present_with_sig(norm: str, sig: _CanarySignature) -> bool:
    return _PreparedCanaryText(norm).matches(sig)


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
    return _PreparedCanaryText(norm).matches(sig)


canary_present_in_text = canary_present


def _canary_present_in_prepared(prepared: _PreparedCanaryText, canary: str) -> bool:
    norm_canary = _normalized_canary(canary)
    if not norm_canary:
        return False
    return prepared.matches(_canary_signature(norm_canary))


def any_canary_present(text: str, canary_tokens: Sequence[str]) -> bool:
    """Check all configured `canary_tokens` against `text` while preparing decoded/normalized views at most once."""
    sigs: list[_CanarySignature] = []
    for canary in canary_tokens:
        if not canary:
            continue
        if canary in text:
            return True
        norm_canary = _normalized_canary(canary)
        if norm_canary:
            sigs.append(_canary_signature(norm_canary))
    if not sigs:
        return False
    prepared = _PreparedCanaryText(normalize_str(text))
    return any(prepared.matches(sig) for sig in sigs)


def _redact_canary_with_prepared(text: str, prepared: _PreparedCanaryText, canary: str) -> tuple[str, bool]:
    if not canary:
        return text, False
    norm_canary = _normalized_canary(canary)
    raw_in = canary in text
    if not raw_in and not norm_canary:
        return text, False
    sig = _canary_signature(norm_canary) if norm_canary else None
    matched = raw_in or (sig is not None and prepared.matches(sig))
    if not matched:
        return text, False
    sanitized = text.replace(canary, "[REDACTED_CANARY]")
    if sig is not None:
        sanitized = sig.obfuscated_re.sub("[REDACTED_CANARY]", sanitized)
        norm_after = normalize_str(sanitized)
        if canary in sanitized or _PreparedCanaryText(norm_after).matches(sig):
            sanitized = "[REDACTED_CANARY]"
    return sanitized, True


def _redact_canary_with_norm(text: str, norm_text: str, canary: str) -> tuple[str, bool]:
    return _redact_canary_with_prepared(text, _PreparedCanaryText(norm_text), canary)


def redact_canary_in_text(text: str, canary: str) -> tuple[str, bool]:
    """Detect and redact any plain, obfuscated, reversed, interleaved, or encoded occurrence of `canary`."""
    return _redact_canary_with_prepared(text, _PreparedCanaryText(normalize_str(text)), canary)


def redact_canaries_in_text(text: str, canary_tokens: Sequence[str]) -> str:
    """Redact any raw, invisible-obfuscated, or encoded occurrence of `canary_tokens` in one shared preparation pass."""
    if not any(canary_tokens):
        return text
    sanitized = text
    prepared: _PreparedCanaryText | None = None
    for canary in canary_tokens:
        if not canary:
            continue
        if prepared is None:
            prepared = _PreparedCanaryText(normalize_str(sanitized))
        next_sanitized, _ = _redact_canary_with_prepared(sanitized, prepared, canary)
        if next_sanitized != sanitized:
            sanitized = next_sanitized
            prepared = None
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


def _build_split_fragment_chunks(norm_pieces: Sequence[str]) -> tuple[str, ...]:
    chunks: list[str] = []
    chunk: list[str] = []
    chunk_chars = 0
    for piece in norm_pieces:
        folded_piece = piece.casefold()
        if not folded_piece:
            continue
        chunk.append(folded_piece)
        chunk_chars += len(folded_piece)
        if chunk_chars >= _SPLIT_SCAN_CHUNK_CHARS:
            chunks.append("\x00".join(chunk))
            chunk.clear()
            chunk_chars = 0
    if chunk:
        chunks.append("\x00".join(chunk))
    return tuple(chunks)


def _split_fragments_from_chunks(chunks: Sequence[str], norm_canary: str) -> bool:
    folded = norm_canary.casefold()
    k = split_fragment_length(norm_canary)
    if len(folded) < k:
        return False
    windows = {folded[i : i + k] for i in range(len(folded) - k + 1)}
    pending = set(windows)
    for text in chunks:
        for w in [w for w in pending if w in text]:
            pending.discard(w)
        if not pending:
            break
    found = windows - pending
    covered = [False] * len(folded)
    for i in range(len(folded) - k + 1):
        if folded[i : i + k] in found:
            covered[i : i + k] = [True] * k
    return all(covered)


def _split_fragments_from_normalized(norm_pieces: Sequence[str], norm_canary: str) -> bool:
    chunks = _build_split_fragment_chunks(norm_pieces)
    return _split_fragments_from_chunks(chunks, norm_canary)


def _split_fragments_cover_canary(value: Any, norm_canary: str) -> bool:
    """
    True when every character of the canary lies inside some fragment (of at least `split_fragment_length` chars)
    found in one of the strings in `value`, regardless of piece order, interleaving, or padding size.
    """
    norm_pieces = [n for s in _iter_json_strings(value) if (n := normalize_str(s))]
    return _split_fragments_from_normalized(norm_pieces, norm_canary)


def _iter_view_windows(view: str, *, overlap_chars: int) -> Iterator[str]:
    if len(view) <= _SPLIT_VIEW_WINDOW_CHARS:
        yield view
        return
    step = max(1, _SPLIT_VIEW_WINDOW_CHARS - overlap_chars)
    for start in range(0, len(view), step):
        yield view[start : start + _SPLIT_VIEW_WINDOW_CHARS]
        if start + _SPLIT_VIEW_WINDOW_CHARS >= len(view):
            break


def _view_has_canary(view: str, canary: str, *, overlap_chars: int) -> bool:
    return any(canary_present(window, canary) for window in _iter_view_windows(view, overlap_chars=overlap_chars))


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


def _find_split_canaries_in_extracted(
    canaries: Sequence[str],
    *,
    skip_indices: set[int] | frozenset[int],
    val_view_info: tuple[str, int],
    key_view_info: tuple[str, int],
    both_view_info: tuple[str, int],
    norm_pieces: Sequence[str],
    total_norm_chars: int,
    include_single_piece_views: bool,
    stop_on_first: bool = False,
) -> list[int]:
    eligible: list[tuple[int, str, _CanarySignature]] = []
    for idx, canary in enumerate(canaries):
        if idx in skip_indices or not canary:
            continue
        norm_canary = _normalized_canary(canary)
        if len(norm_canary) < 8:
            continue
        eligible.append((idx, norm_canary, _canary_signature(norm_canary)))

    if not eligible:
        return []

    min_count = 1 if include_single_piece_views else 2
    candidate_views = tuple(
        dict.fromkeys(
            view for view, count in (val_view_info, key_view_info, both_view_info) if view and count >= min_count
        )
    )
    matched: set[int] = set()
    remaining = list(eligible)

    if candidate_views:
        max_canary_len = max(len(nc) for _, nc, _ in remaining)
        overlap_chars = max(2_048, 8 * max_canary_len)
        seen_windows: set[str] = set()
        for view in candidate_views:
            for window in _iter_view_windows(view, overlap_chars=overlap_chars):
                if window in seen_windows:
                    continue
                seen_windows.add(window)
                prepared = _PreparedCanaryText(normalize_str(window))
                next_remaining: list[tuple[int, str, _CanarySignature]] = []
                for idx, nc, sig in remaining:
                    if prepared.matches(sig):
                        matched.add(idx)
                        if stop_on_first:
                            return [idx]
                    else:
                        next_remaining.append((idx, nc, sig))
                remaining = next_remaining
                if not remaining:
                    return sorted(matched)

    fragment_candidates = [
        (idx, nc)
        for idx, nc, _ in remaining
        if len(nc) >= SPLIT_COVERAGE_MIN_CANARY_CHARS and total_norm_chars >= len(nc)
    ]
    if fragment_candidates:
        chunks = _build_split_fragment_chunks(norm_pieces)
        for idx, nc in fragment_candidates:
            if _split_fragments_from_chunks(chunks, nc):
                matched.add(idx)
                if stop_on_first:
                    return [idx]

    return sorted(matched)


def any_canary_present_in_json(value: object, canary_tokens: Sequence[str]) -> bool:
    """Detect whether any canary in `canary_tokens` is split across the strings of a list/tuple/dict."""
    if not isinstance(value, list | tuple | dict) or not canary_tokens:
        return False
    eligible_canaries = tuple(c for c in canary_tokens if c and len(_normalized_canary(c)) >= 8)
    if not eligible_canaries:
        return False
    val_info, key_info, both_info, norm_pieces, total_norm_chars = _extract_split_views_and_pieces(
        value, max_chars=None
    )
    return bool(
        _find_split_canaries_in_extracted(
            eligible_canaries,
            skip_indices=frozenset(),
            val_view_info=val_info,
            key_view_info=key_info,
            both_view_info=both_info,
            norm_pieces=norm_pieces,
            total_norm_chars=total_norm_chars,
            include_single_piece_views=True,
            stop_on_first=True,
        )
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
