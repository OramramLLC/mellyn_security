"""
Shared stdlib text normalization, entropy metrics, encoded-token decoders, and scanner data types.

Leaf module of the `mellyn.core.scan*` family: imports ONLY the Python standard library and
`mellyn.core.normalize`. Zero Pydantic imports.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from mellyn.core.normalize import (
    has_invisible_unicode,
    normalize_str,
    strip_invisible,
)

_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    r"\u2800\u3164\ufeff\uffa0\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)

_CREDENTIAL_ASSIGN_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|token|secret|password|passwd|auth_token|access_key|bearer)\b"
    r"""\s*[:=]\s*["']?([A-Za-z0-9._~+/=-]{16,})["']?"""
)
_OPAQUE_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_+/=.-])([A-Za-z0-9_+/=-]{20,})(?![A-Za-z0-9_+/=.-])")
_JWT_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_+/=-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,})(?![A-Za-z0-9_+/=-])"
)
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_REDACTION_PLACEHOLDERS: frozenset[str] = frozenset(
    {"REDACTED_CANARY", "REDACTED_SECRET", "REDACTED_BLOCKED", "REDACTED_HIGH_ENTROPY"}
)
_FULL_REDACTION_PLACEHOLDERS: frozenset[str] = frozenset(
    {"[REDACTED_CANARY]", "[REDACTED_SECRET]", "[REDACTED_BLOCKED]", "[REDACTED_HIGH_ENTROPY]"}
)

_NON_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")
_HEX_CANDIDATE_RE = re.compile(r"[0-9A-Fa-f]{16,}")
_HEX_SECRET_CANDIDATE_RE = re.compile(r"[0-9A-Fa-f]{32,}")
_DELIMITED_HEX_CANDIDATE_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:\-\s]+){7,}[0-9A-Fa-f]{2}")
_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_ESCAPE_SEQUENCE_RE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u\{([0-9A-Fa-f]{1,6})\}|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8}))")

_SECRET_DELIMITED_HEX_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:\-\s,]+){15,}[0-9A-Fa-f]{2}")
_SECRET_0X_HEX_RE = re.compile(r"(?:0[xX][0-9A-Fa-f]{2}[\s,]*){16,}")
_SECRET_DECIMAL_RE = re.compile(r"(?<![\d.])(?:\d{1,3}[\s,;]+){15,}\d{1,3}")
_SECRET_B64_RE = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
_NON_HEX_RE = re.compile(r"[^0-9A-Fa-f]")
_OX_BYTE_RE = re.compile(r"0[xX]([0-9A-Fa-f]{2})")

SPLIT_COVERAGE_MIN_CANARY_CHARS = 16
_HEX_ALPHABET = frozenset("0123456789abcdef")
_SPLIT_SCAN_CHUNK_CHARS = 65_536
_SPLIT_VIEW_WINDOW_CHARS = 131_072
_MAX_SCAN_DEPTH = 64
MAX_SCAN_DEPTH = _MAX_SCAN_DEPTH


@dataclass(frozen=True)
class ScannerConfig:
    """Configuration for deterministic obfuscated canary, secret, high-entropy, and regex payload scanning."""

    canary_tokens: tuple[str, ...] = ()
    block_known_secrets: bool = True
    aad_kill_on_leak: bool = True
    blocked_patterns: tuple[str, ...] = ()
    detect_high_entropy: bool = False
    entropy_threshold: float = 4.0
    min_entropy_length: int = 20

    def __post_init__(self) -> None:
        if not isinstance(self.detect_high_entropy, bool):
            raise ValueError("detect_high_entropy must be a boolean.")
        if (
            isinstance(self.entropy_threshold, bool)
            or not isinstance(self.entropy_threshold, int | float)
            or not math.isfinite(self.entropy_threshold)
            or self.entropy_threshold <= 0.0
        ):
            raise ValueError("entropy_threshold must be a finite number > 0.")
        if (
            isinstance(self.min_entropy_length, bool)
            or not isinstance(self.min_entropy_length, int)
            or self.min_entropy_length < 8
        ):
            raise ValueError("min_entropy_length must be an integer >= 8.")
        for idx, pattern in enumerate(self.blocked_patterns):
            if not isinstance(pattern, str) or not pattern:
                raise ValueError(f"blocked_patterns[{idx}] must be a non-empty regex string.")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid regex in blocked_patterns[{idx}]: {exc}") from exc


@dataclass(frozen=True)
class ScanFinding:
    """Redacted finding record (holds only kind, rule ID, field path, and SHA-256 digest of matched text)."""

    kind: str
    rule_id: str
    field_path: str
    match_sha256: str


@dataclass(frozen=True)
class ScanResult:
    """Summary of scanning a request or response payload through the gateway interface."""

    clean: bool
    canary_matched: bool
    secret_matched: bool
    blocked_pattern_matched: bool
    findings: tuple[ScanFinding, ...]
    high_entropy_matched: bool = False


@dataclass(frozen=True)
class CoreScanOutcome:
    """Full scan result including redacted payload when `redact=True`."""

    clean: bool
    canary_matched: bool
    secret_matched: bool
    high_entropy_matched: bool
    blocked_pattern_matched: bool
    findings: tuple[ScanFinding, ...]
    redacted_payload: Any = None


def strip_invisible_unicode(text: str) -> str:
    """Remove invisible format, tag, variation-selector, and filler codepoints from `text`."""
    return strip_invisible(text)


def normalize_scan_text(text: str) -> str:
    """Normalize text for stricter detection checks (never for relaxing allow rules)."""
    return normalize_str(text)


def invisible_unicode_tools(entries: Sequence[Any]) -> list[str]:
    """
    Labels of tool or resource definitions containing invisible format/tag characters anywhere, keys included.

    Uses `has_invisible_unicode` so every `Cf`, tag, variation-selector, and filler character is caught without
    relying on recursion depth limits.
    """
    flagged: list[str] = []
    for idx, entry in enumerate(entries):
        if has_invisible_unicode(entry):
            raw_name = entry.get("name") if isinstance(entry, dict) else None
            label = raw_name if isinstance(raw_name, str) and not has_invisible_unicode(raw_name) else f"#{idx}"
            flagged.append(repr(label))
    return flagged


def _hash_match(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()


def shannon_entropy(token: str) -> float:
    """Compute Shannon entropy in bits per character for `token`."""
    if not token:
        return 0.0
    length = len(token)
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _character_classes(token: str) -> int:
    has_lower = has_upper = has_digit = has_other = False
    for c in token:
        if "a" <= c <= "z":
            has_lower = True
        elif "A" <= c <= "Z":
            has_upper = True
        elif "0" <= c <= "9":
            has_digit = True
        else:
            has_other = True
    return has_lower + has_upper + has_digit + has_other


def _is_high_entropy_candidate(token: str, *, threshold: float, min_length: int, contextual: bool) -> bool:
    if token in _REDACTION_PLACEHOLDERS:
        return False
    eff_min = min(min_length, 16) if contextual else min_length
    if len(token) < eff_min:
        return False
    if len(token) == 36 and _UUID_RE.fullmatch(token):
        return False
    if not contextual and token == token.lower() and _HEX_ONLY_RE.fullmatch(token):
        # Plain lowercase hex (such as SHA-256 digests) is skipped unless paired with a credential label.
        return False
    required_classes = 2 if contextual else 3
    if _character_classes(token) < required_classes:
        return False
    return shannon_entropy(token) >= threshold


def unescape_text(text: str) -> str | None:
    """Decode `\\xNN`, `\\uNNNN`, `\\u{N..}` and `\\UNNNNNNNN` escapes; `None` when there are none to decode."""
    if "\\" not in text:
        return None

    def _sub(m: re.Match[str]) -> str:
        code = int(next(g for g in m.groups() if g is not None), 16)
        return chr(code) if code <= sys.maxunicode else m.group(0)

    out = _ESCAPE_SEQUENCE_RE.sub(_sub, text)
    return out if out != text else None


def _hex_token_texts(tok: str) -> Iterator[str]:
    hex_digits = _NON_HEX_RE.sub("", tok)
    candidates = (hex_digits,) if len(hex_digits) % 2 == 0 else (hex_digits[:-1], hex_digits[1:])
    for cand in candidates:
        try:
            yield bytes.fromhex(cand).decode("utf-8", errors="ignore")
        except ValueError:
            continue


def _ox_hex_token_texts(tok: str) -> Iterator[str]:
    yield bytes.fromhex("".join(_OX_BYTE_RE.findall(tok))).decode("utf-8", errors="ignore")


def _decimal_token_texts(tok: str) -> Iterator[str]:
    run: list[int] = []
    for raw_n in re.findall(r"\d+", tok):
        val = int(raw_n)
        if val <= 255:
            run.append(val)
        else:
            if len(run) >= 12:
                yield bytes(run).decode("utf-8", errors="ignore")
            run.clear()
    if len(run) >= 12:
        yield bytes(run).decode("utf-8", errors="ignore")


def _b64_token_texts(tok: str, *, min_shifted_len: int = 0) -> Iterator[str]:
    core = tok.rstrip("=").replace("-", "+").replace("_", "/")
    for offset in (0, 1, 2, 3):
        shifted = core[offset:]
        if len(shifted) < min_shifted_len:
            continue
        rem = len(shifted) % 4
        if rem == 1:
            shifted = shifted[:-1]
        elif rem:
            shifted += "=" * (4 - rem)
        try:
            yield base64.b64decode(shifted, validate=False).decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            continue


_ENCODED_SECRET_DECODERS: tuple[tuple[int, str | None, re.Pattern[str], Callable[[str], Iterator[str]]], ...] = (
    (64, "0x", _SECRET_0X_HEX_RE, _ox_hex_token_texts),
    (31, None, _SECRET_DECIMAL_RE, _decimal_token_texts),
    (47, None, _SECRET_DELIMITED_HEX_RE, _hex_token_texts),
    (32, None, _HEX_SECRET_CANDIDATE_RE, _hex_token_texts),
    (20, None, _SECRET_B64_RE, _b64_token_texts),
)
