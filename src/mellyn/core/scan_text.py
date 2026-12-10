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
import zlib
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

_IMAGE_B64_PREFIXES: tuple[str, ...] = ("iVBORw0KGg", "/9j/", "R0lGODlh", "R0lGODdh", "UklGR")
_DATA_IMAGE_URI_RE = re.compile(
    r"(?i)^data:image/(png|jpeg|jpg|gif|webp)(?:;[a-z0-9.+-]+=[a-z0-9.+-]+)*;base64,([A-Za-z0-9+/\r\n]+={0,2}[\r\n]*)$"
)
_RAW_B64_BODY_RE = re.compile(r"^[A-Za-z0-9+/\r\n]+={0,2}[\r\n]*$")
_MAX_IMAGE_SEGMENTS = 4096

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


# Image containers are exempt from high-entropy detection only when every byte is accounted for: standard chunk or
# segment types, small fixed-format metadata, text metadata (returned for scanning), and pixel data bounded by the
# declared dimensions. Unknown, private or binary-metadata chunks (PNG private chunks, iCCP/eXIf, JPEG APP1+, GIF
# application extensions, WebP EXIF/ICCP/XMP) void the exemption, so the payload is scanned like any other token.
# Residual: pixel values themselves can still encode data (steganography), up to the declared image size.
_IMAGE_OVERHEAD_BUDGET = 1024
_MAX_IMAGE_RAW_BYTES = 64 * 1024 * 1024
_MAX_IMAGE_TEXT_BYTES = 1024 * 1024
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_CHANNELS: dict[int, int] = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_PNG_SMALL_ANCILLARY: dict[bytes, int] = {
    b"gAMA": 4,
    b"cHRM": 32,
    b"sRGB": 1,
    b"sBIT": 4,
    b"bKGD": 6,
    b"pHYs": 9,
    b"tIME": 7,
    b"cICP": 4,
}
_PNG_TEXT_CHUNKS = frozenset({b"tEXt", b"zTXt", b"iTXt"})
_JPEG_SOF_MARKERS = frozenset({0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF})
_JPEG_TABLE_MARKERS = frozenset({0xC4, 0xCC, 0xDB, 0xDD})
_GIF_LOOP_APPS = frozenset({b"NETSCAPE2.0", b"ANIMEXTS1.0"})
_WEBP_ALLOWED_CHUNKS = frozenset({b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANIM", b"ANMF"})


def _inflate_exact(data: bytes, limit: int) -> bytes | None:
    """Inflate one complete zlib stream of at most `limit` bytes with no trailing input; None otherwise."""
    inflater = zlib.decompressobj()
    try:
        out = inflater.decompress(data, limit + 1)
    except zlib.error:
        return None
    if len(out) > limit or not inflater.eof or inflater.unused_data or inflater.unconsumed_tail:
        return None
    return out


def _png_text_chunk(chunk_type: bytes, chunk_data: bytes) -> str | None:
    """Decode a tEXt/zTXt/iTXt chunk to scannable text, or None when it is malformed."""
    keyword, sep, rest = chunk_data.partition(b"\x00")
    if not sep or not 1 <= len(keyword) <= 79:
        return None
    if chunk_type == b"tEXt":
        body = rest
    elif chunk_type == b"zTXt":
        if not rest or rest[0] != 0:
            return None
        inflated = _inflate_exact(rest[1:], _MAX_IMAGE_TEXT_BYTES)
        if inflated is None:
            return None
        body = inflated
    else:
        if len(rest) < 2 or rest[0] not in (0, 1) or rest[1] != 0:
            return None
        lang, sep_lang, tail = rest[2:].partition(b"\x00")
        translated, sep_tr, text = tail.partition(b"\x00")
        if not (sep_lang and sep_tr):
            return None
        if rest[0] == 1:
            inflated = _inflate_exact(text, _MAX_IMAGE_TEXT_BYTES)
            if inflated is None:
                return None
            text = inflated
        body = b" ".join((lang, translated, text))
    return (keyword + b" " + body).replace(b"\x00", b" ").decode("utf-8", errors="replace")


def _verify_png(data: bytes) -> tuple[bool, tuple[str, ...]]:
    """
    Verify a non-interlaced PNG built only from standard chunks, ending at IEND with zero trailing bytes, whose IDAT
    stream inflates to exactly the size IHDR declares (valid row filter bytes) and whose palette is bounded by the
    pixel count. Text chunks are returned for scanning.
    """
    if len(data) < 45 or data[:8] != _PNG_SIGNATURE:
        return False, ()
    offset = 8
    chunks = 0
    saw_iend = False
    idat_closed = False
    meta_texts: list[str] = []
    idat = bytearray()
    ctype = -1
    height = 0
    row_bytes = 0
    expected_raw = 0
    max_palette = 0
    palette_entries = 0
    while offset < len(data):
        chunks += 1
        if chunks > _MAX_IMAGE_SEGMENTS or offset + 12 > len(data):
            return False, ()
        chunk_len = int.from_bytes(data[offset : offset + 4], "big")
        chunk_type = data[offset + 4 : offset + 8]
        if not all((65 <= b <= 90) or (97 <= b <= 122) for b in chunk_type):
            return False, ()
        data_start = offset + 8
        data_end = data_start + chunk_len
        next_offset = data_end + 4
        if next_offset > len(data):
            return False, ()
        chunk_data = data[data_start:data_end]
        if idat and chunk_type != b"IDAT":
            idat_closed = True
        if chunks == 1:
            if chunk_type != b"IHDR" or chunk_len != 13:
                return False, ()
            width = int.from_bytes(chunk_data[0:4], "big")
            height = int.from_bytes(chunk_data[4:8], "big")
            bit_depth, ctype, compression, filter_method, interlace = chunk_data[8:13]
            channels = _PNG_CHANNELS.get(ctype)
            if (
                width <= 0
                or height <= 0
                or channels is None
                or bit_depth not in (1, 2, 4, 8, 16)
                or compression
                or filter_method
                or interlace
            ):
                return False, ()
            row_bytes = (width * channels * bit_depth + 7) // 8
            expected_raw = height * (1 + row_bytes)
            if expected_raw > _MAX_IMAGE_RAW_BYTES:
                return False, ()
            max_palette = min(1 << min(bit_depth, 8), width * height)
        elif chunk_type == b"IHDR":
            return False, ()
        elif chunk_type == b"PLTE":
            entries = chunk_len // 3
            if ctype != 3 or palette_entries or idat or chunk_len % 3 or not 0 < entries <= max_palette:
                return False, ()
            palette_entries = entries
        elif chunk_type == b"tRNS":
            if ctype == 3:
                if idat or not 0 < chunk_len <= palette_entries:
                    return False, ()
            elif chunk_len != {0: 2, 2: 6}.get(ctype, -1):
                return False, ()
        elif chunk_type == b"IDAT":
            if idat_closed or (ctype == 3 and not palette_entries):
                return False, ()
            idat.extend(chunk_data)
            if len(idat) > expected_raw + expected_raw // 64 + _IMAGE_OVERHEAD_BUDGET:
                return False, ()
        elif chunk_type == b"IEND":
            if chunk_len != 0:
                return False, ()
            saw_iend = True
            offset = next_offset
            break
        elif chunk_type in _PNG_TEXT_CHUNKS:
            text = _png_text_chunk(chunk_type, chunk_data)
            if text is None:
                return False, ()
            meta_texts.append(text)
        elif chunk_type in _PNG_SMALL_ANCILLARY:
            if chunk_len > _PNG_SMALL_ANCILLARY[chunk_type]:
                return False, ()
        else:
            return False, ()
        offset = next_offset
    if not (saw_iend and idat and offset == len(data)):
        return False, ()
    raw = _inflate_exact(bytes(idat), expected_raw)
    if raw is None or len(raw) != expected_raw:
        return False, ()
    if any(raw[row * (1 + row_bytes)] > 4 for row in range(height)):
        return False, ()
    return True, tuple(meta_texts)


def _verify_jpeg(data: bytes) -> tuple[bool, tuple[str, ...]]:
    """
    Verify JPEG SOI/segment framing and EOI termination with zero trailing bytes, using only frame, table, scan,
    restart, comment, thumbnail-free JFIF APP0 and Adobe APP14 segments, with a total size bounded by the frame's
    declared samples. Comments are returned for scanning.
    """
    if len(data) < 4 or data[:2] != b"\xff\xd8" or data[2] != 0xFF:
        return False, ()
    pos = 2
    segments = 0
    saw_eoi = False
    samples = 0
    text_bytes = 0
    meta_texts: list[str] = []
    while pos < len(data):
        segments += 1
        if segments > _MAX_IMAGE_SEGMENTS or data[pos] != 0xFF:
            return False, ()
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            return False, ()
        marker = data[pos]
        pos += 1
        if marker == 0x00:
            return False, ()
        if marker == 0xD9:
            saw_eoi = True
            break
        if marker == 0x01 or (0xD0 <= marker <= 0xD7):
            continue
        if marker == 0xD8:
            return False, ()
        if pos + 2 > len(data):
            return False, ()
        seg_len = int.from_bytes(data[pos : pos + 2], "big")
        if seg_len < 2 or pos + seg_len > len(data):
            return False, ()
        seg = data[pos + 2 : pos + seg_len]
        if marker == 0xFE:
            meta_texts.append(seg.decode("utf-8", errors="replace"))
            text_bytes += seg_len + 2
        elif marker in _JPEG_SOF_MARKERS:
            if samples or len(seg) < 6:
                return False, ()
            height = int.from_bytes(seg[1:3], "big")
            width = int.from_bytes(seg[3:5], "big")
            components = seg[5]
            if width <= 0 or height <= 0 or not 1 <= components <= 4 or len(seg) != 6 + 3 * components:
                return False, ()
            samples = width * height * components
        elif marker == 0xE0:
            # JFIF APP0 with no embedded thumbnail (X/Ythumbnail == 0).
            if seg_len != 16 or seg[:5] != b"JFIF\x00" or seg[12:14] != b"\x00\x00":
                return False, ()
        elif marker == 0xEE:
            if seg_len != 14 or seg[:5] != b"Adobe":
                return False, ()
        elif marker != 0xDA and marker not in _JPEG_TABLE_MARKERS:
            return False, ()
        pos += seg_len
        if marker == 0xDA:
            if not samples:
                return False, ()
            while True:
                ff_idx = data.find(b"\xff", pos)
                if ff_idx == -1:
                    return False, ()
                pos = ff_idx
                scan_ff = ff_idx
                while scan_ff < len(data) and data[scan_ff] == 0xFF:
                    scan_ff += 1
                if scan_ff >= len(data):
                    return False, ()
                next_b = data[scan_ff]
                if next_b == 0x00 or (0xD0 <= next_b <= 0xD7):
                    pos = scan_ff + 1
                    continue
                break
    if not (saw_eoi and pos == len(data) and samples):
        return False, ()
    if len(data) - text_bytes > 2 * samples + _IMAGE_OVERHEAD_BUDGET:
        return False, ()
    return True, tuple(meta_texts)


def _read_gif_subblocks(data: bytes, pos: int) -> tuple[int | None, bytes]:
    chunks = bytearray()
    steps = 0
    while pos < len(data):
        steps += 1
        if steps > _MAX_IMAGE_SEGMENTS:
            return None, b""
        size = data[pos]
        pos += 1
        if size == 0:
            return pos, bytes(chunks)
        if pos + size > len(data):
            return None, b""
        chunks.extend(data[pos : pos + size])
        pos += size
    return None, b""


def _gif_palette_ok(packed: int, pixels: int) -> bool:
    """A colour table may not hold more entries than the image has pixels (minimum table size is 2)."""
    return not packed & 0x80 or (1 << ((packed & 0x07) + 1)) <= max(2, pixels)


def _verify_gif(data: bytes) -> tuple[bool, tuple[str, ...]]:
    """
    Verify a GIF87a/89a header, image, graphic-control, comment, plain-text and loop-only application blocks, ending
    at the trailer, with colour tables and LZW data bounded by the declared pixels. Text blocks are returned for
    scanning.
    """
    if len(data) < 14 or data[:6] not in (b"GIF87a", b"GIF89a"):
        return False, ()
    screen_pixels = int.from_bytes(data[6:8], "little") * int.from_bytes(data[8:10], "little")
    packed = data[10]
    if not screen_pixels or not _gif_palette_ok(packed, screen_pixels):
        return False, ()
    pos = 13
    if packed & 0x80:
        pos += 3 * (1 << ((packed & 0x07) + 1))
        if pos > len(data):
            return False, ()
    blocks = 0
    frame_pixels = 0
    text_bytes = 0
    meta_texts: list[str] = []
    while pos < len(data):
        blocks += 1
        if blocks > _MAX_IMAGE_SEGMENTS:
            return False, ()
        intro = data[pos]
        pos += 1
        if intro == 0x3B:
            if pos != len(data) or not frame_pixels:
                return False, ()
            if len(data) - text_bytes > 2 * frame_pixels + _IMAGE_OVERHEAD_BUDGET:
                return False, ()
            return True, tuple(meta_texts)
        if intro == 0x2C:
            if pos + 9 > len(data):
                return False, ()
            pixels = int.from_bytes(data[pos + 4 : pos + 6], "little") * int.from_bytes(
                data[pos + 6 : pos + 8], "little"
            )
            img_packed = data[pos + 8]
            if not pixels or not _gif_palette_ok(img_packed, pixels):
                return False, ()
            frame_pixels += pixels
            pos += 9
            if img_packed & 0x80:
                pos += 3 * (1 << ((img_packed & 0x07) + 1))
                if pos > len(data):
                    return False, ()
            if pos >= len(data):
                return False, ()
            pos += 1
            next_pos, _ = _read_gif_subblocks(data, pos)
            if next_pos is None:
                return False, ()
            pos = next_pos
        elif intro == 0x21:
            if pos >= len(data):
                return False, ()
            label = data[pos]
            pos += 1
            next_pos, ext_bytes = _read_gif_subblocks(data, pos)
            if next_pos is None:
                return False, ()
            if label in (0xFE, 0x01):
                meta_texts.append(ext_bytes.decode("utf-8", errors="replace"))
                text_bytes += next_pos - pos + 2
            elif label == 0xF9:
                if len(ext_bytes) != 4:
                    return False, ()
            elif label == 0xFF:
                # Only the animation-loop extension: an 11-byte identifier then one 3-byte sub-block.
                if next_pos - pos != 1 + 11 + 1 + 3 + 1 or ext_bytes[:11] not in _GIF_LOOP_APPS:
                    return False, ()
            else:
                return False, ()
            pos = next_pos
        else:
            return False, ()
    return False, ()


def _webp_dimensions(fourcc: bytes, payload: bytes) -> int:
    """Pixel count declared by a VP8X, VP8 or VP8L chunk, or 0 when it cannot be read."""
    if fourcc == b"VP8X" and len(payload) >= 10:
        return (int.from_bytes(payload[4:7], "little") + 1) * (int.from_bytes(payload[7:10], "little") + 1)
    if fourcc == b"VP8 " and len(payload) >= 10 and payload[3:6] == b"\x9d\x01\x2a":
        return (int.from_bytes(payload[6:8], "little") & 0x3FFF) * (int.from_bytes(payload[8:10], "little") & 0x3FFF)
    if fourcc == b"VP8L" and len(payload) >= 5 and payload[0] == 0x2F:
        bits = int.from_bytes(payload[1:5], "little")
        return ((bits & 0x3FFF) + 1) * (((bits >> 14) & 0x3FFF) + 1)
    return 0


def _verify_webp(data: bytes) -> tuple[bool, tuple[str, ...]]:
    """
    Verify a RIFF/WEBP header and chunk tiling with zero trailing bytes, using only image, alpha and animation chunks,
    with a total size bounded by the declared canvas and frame count.
    """
    if len(data) < 20 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return False, ()
    riff_size = int.from_bytes(data[4:8], "little")
    if riff_size + 8 != len(data):
        return False, ()
    if data[12:16] not in (b"VP8 ", b"VP8L", b"VP8X"):
        return False, ()
    offset = 12
    chunks = 0
    canvas_pixels = 0
    frames = 0
    while offset < len(data):
        chunks += 1
        if chunks > _MAX_IMAGE_SEGMENTS or offset + 8 > len(data):
            return False, ()
        fourcc = data[offset : offset + 4]
        if fourcc not in _WEBP_ALLOWED_CHUNKS:
            return False, ()
        chunk_size = int.from_bytes(data[offset + 4 : offset + 8], "little")
        padded_size = chunk_size + (chunk_size & 1)
        payload = data[offset + 8 : offset + 8 + chunk_size]
        if chunks == 1:
            canvas_pixels = _webp_dimensions(fourcc, payload)
            if not canvas_pixels:
                return False, ()
        if fourcc in (b"VP8 ", b"VP8L", b"ANMF"):
            frames += 1
        offset += 8 + padded_size
        if offset > len(data):
            return False, ()
    if offset != len(data) or not frames:
        return False, ()
    if len(data) > 4 * canvas_pixels * frames + _IMAGE_OVERHEAD_BUDGET:
        return False, ()
    return True, ()


def _detect_image_container(data: bytes) -> tuple[str | None, tuple[str, ...]]:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        ok, meta = _verify_png(data)
        return ("png", meta) if ok else (None, ())
    if data.startswith(b"\xff\xd8"):
        ok, meta = _verify_jpeg(data)
        return ("jpeg", meta) if ok else (None, ())
    if data.startswith((b"GIF87a", b"GIF89a")):
        ok, meta = _verify_gif(data)
        return ("gif", meta) if ok else (None, ())
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        ok, meta = _verify_webp(data)
        return ("webp", meta) if ok else (None, ())
    return None, ()


def _decode_verified_b64(b64_raw: str) -> bytes | None:
    compact = b64_raw.replace("\r", "").replace("\n", "")
    if len(compact) < 16 or len(compact) % 4 != 0 or not compact.startswith(_IMAGE_B64_PREFIXES):
        return None
    try:
        return base64.b64decode(compact.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return None


def inspect_base64_image(text: str) -> tuple[str | None, tuple[str, ...]]:
    """
    Validate a base64 `data:image/...` URI or raw base64 payload against binary image containers
    (PNG, JPEG, GIF, WebP) with exact end-of-container framing (zero trailing bytes).

    Returns `(format_name, metadata_texts)` when valid, or `(None, ())` otherwise.
    Never trusts MIME/type labels without verifying matching binary headers and framing.
    """
    if len(text) < 16 or has_invisible_unicode(text):
        return None, ()
    uri_match = _DATA_IMAGE_URI_RE.fullmatch(text)
    if uri_match is not None:
        declared = "jpeg" if uri_match.group(1).lower() == "jpg" else uri_match.group(1).lower()
        decoded = _decode_verified_b64(uri_match.group(2))
        if decoded is None:
            return None, ()
        fmt, meta = _detect_image_container(decoded)
        if fmt != declared:
            return None, ()
        return fmt, meta
    if _RAW_B64_BODY_RE.fullmatch(text):
        decoded = _decode_verified_b64(text)
        if decoded is None:
            return None, ()
        return _detect_image_container(decoded)
    return None, ()
