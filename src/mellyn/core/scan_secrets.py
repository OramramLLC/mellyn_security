"""
Stdlib known-credential rules, multi-layer decoded secret detection, and redaction helpers.

Imports ONLY the Python standard library, `mellyn.core.normalize`, `mellyn.core.scan_text`,
and `mellyn.core.scan_canary`.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from urllib.parse import unquote

from mellyn.core.normalize import normalize_str
from mellyn.core.scan_canary import redact_canary_in_text
from mellyn.core.scan_text import (
    _ENCODED_SECRET_DECODERS,
    ScanFinding,
    _hash_match,
    unescape_text,
)

KNOWN_SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "url-userinfo-password",
        # The lookbehind makes a scheme start only at a token boundary; without it every letter of a long word
        # starts a new attempt and the scan becomes quadratic.
        re.compile(r"(?<![A-Za-z0-9+-])[A-Za-z][A-Za-z0-9+-]*://[^/\s:@]+:([^@\s/]+)@"),
    ),
    (
        "openai-api-key",
        re.compile(r"sk-(?:proj|svcacct|None)-[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9]{48}"),
    ),
    (
        "anthropic-api-key",
        re.compile(r"sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{10,}"),
    ),
    (
        "google-gemini-api-key",
        re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    ),
    (
        "huggingface-access-token",
        re.compile(r"hf_[A-Za-z0-9]{20,}"),
    ),
    (
        "langsmith-api-key",
        re.compile(r"lsv2_(?:pt|sk)_[a-f0-9]{16,}_[a-f0-9]{6,}"),
    ),
    (
        "github-token",
        re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    ),
    (
        "github-pat",
        re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    ),
    (
        "aws-access-key",
        re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    ),
    (
        "slack-token",
        re.compile(r"xox[baprs]-[0-9A-Za-z-]{16,}"),
    ),
    (
        "stripe-live-key",
        re.compile(r"(?:sk|rk)_live_[0-9A-Za-z]{16,}"),
    ),
    (
        "private-key-pem",
        # The body may not cross another BEGIN header, so many unterminated headers stay linear to scan.
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:(?!-----BEGIN )[\s\S])*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    (
        "http-auth-header",
        re.compile(r"(?i:(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,})"),
    ),
)

SECRET_REDACTION_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    pat for rule_id, pat in KNOWN_SECRET_RULES if rule_id != "url-userinfo-password"
)
_FAST_SECRET_PREFILTER_RE = re.compile(
    "|".join(
        f"(?:{pat.pattern})"
        for rule_id, pat in KNOWN_SECRET_RULES
        if rule_id not in ("url-userinfo-password", "private-key-pem")
    )
)
_URL_USERINFO_SECRET_RE = re.compile(r"(?<![A-Za-z0-9+-])([A-Za-z][A-Za-z0-9+-]*://[^/\s:@]+:)[^@\s/]+(@)")


def redact_encoded_secret_tokens(text: str, is_secret: Callable[[str], bool]) -> tuple[str, bool]:
    """
    Replace each hex (contiguous, delimited, `0x`), decimal-byte, or Base64/Base64url token whose decoded text
    `is_secret` reports as a credential with `[REDACTED_SECRET]`. Returns `(text, any_replaced)`.
    """
    if len(text) < 20:
        return text, False
    hit = False
    for min_len, hint, pattern, decode in _ENCODED_SECRET_DECODERS:
        if len(text) < min_len:
            continue
        if hint is not None and hint not in text.lower():
            continue
        if pattern.search(text) is None:
            continue

        def _sub(m: re.Match[str], decode: Callable[[str], Iterator[str]] = decode) -> str:
            nonlocal hit
            for decoded in decode(m.group(0)):
                if decoded and len(decoded) >= 10 and is_secret(normalize_str(decoded)):
                    hit = True
                    return "[REDACTED_SECRET]"
            return m.group(0)

        text = pattern.sub(_sub, text)
    return text, hit


def _has_potential_known_secret(text: str) -> bool:
    return (
        ("://" in text)
        or ("-----BEGIN " in text)
        or (len(text) >= 18 and _FAST_SECRET_PREFILTER_RE.search(text) is not None)
    )


def _redact_secret_matches_in_text(
    text: str,
    *,
    field_path: str,
    findings: list[ScanFinding],
    ignore_placeholder: bool,
) -> tuple[str, bool]:
    if not _has_potential_known_secret(text):
        return text, False

    sanitized = text
    secret_hit = False
    for rule_id, pattern in KNOWN_SECRET_RULES:
        if rule_id == "url-userinfo-password" and "://" not in sanitized:
            continue
        if rule_id == "private-key-pem" and "-----BEGIN " not in sanitized:
            continue
        matches = [
            m
            for m in pattern.finditer(sanitized)
            if not (ignore_placeholder and (m.group(1) if m.lastindex else m.group(0)) == "[REDACTED_SECRET]")
        ]
        if not matches:
            continue
        secret_hit = True
        for match in matches:
            matched_val = match.group(1) if match.lastindex else match.group(0)
            findings.append(
                ScanFinding(
                    kind="secret",
                    rule_id=rule_id,
                    field_path=field_path,
                    match_sha256=_hash_match(matched_val),
                )
            )
        if rule_id == "url-userinfo-password":
            sanitized = pattern.sub(
                lambda m: (
                    m.group(0)
                    if (ignore_placeholder and m.group(1) == "[REDACTED_SECRET]")
                    else m.group(0)[: m.start(1) - m.start(0)] + "[REDACTED_SECRET]@"
                ),
                sanitized,
            )
        else:
            sanitized = pattern.sub("[REDACTED_SECRET]", sanitized)
    return sanitized, secret_hit


def _scan_secrets_all_layers(
    text: str,
    *,
    field_path: str,
    findings: list[ScanFinding],
) -> tuple[str, bool]:
    """Run all 13 secret rules across raw, normalized, 1x/2x percent-decoded, unescaped, and encoded layers."""
    sanitized, secret_hit = _redact_secret_matches_in_text(
        text,
        field_path=field_path,
        findings=findings,
        ignore_placeholder=False,
    )
    decoded_layers: list[str] = []

    def _scan_layer(candidate: str) -> tuple[str, bool]:
        nonlocal secret_hit, sanitized
        decoded_layers.append(candidate)
        redacted, hit = _redact_secret_matches_in_text(
            candidate,
            field_path=field_path,
            findings=findings,
            ignore_placeholder=True,
        )
        if hit:
            secret_hit = True
            sanitized = redacted
        return redacted, hit

    raw_norm = normalize_str(sanitized)
    if raw_norm != sanitized:
        norm_redacted, norm_hit = _scan_layer(raw_norm)
        pct_base = norm_redacted if norm_hit else raw_norm
    else:
        pct_base = sanitized

    u1_for_esc: str | None = None
    if "%" in sanitized or "%" in pct_base:
        u1 = normalize_str(unquote(pct_base if "%" in pct_base else sanitized))
        u1_for_esc = u1
        u1_redacted, u1_hit = _scan_layer(u1)
        u2_source = u1_redacted if u1_hit else u1
        if "%" in u2_source:
            _scan_layer(normalize_str(unquote(u2_source)))

    esc_source = next(
        (cand for cand in (sanitized, pct_base, u1_for_esc) if cand is not None and "\\" in cand),
        None,
    )
    if esc_source is not None:
        unescaped = unescape_text(esc_source)
        if unescaped is not None:
            _scan_layer(normalize_str(unescaped))

    def _decoded_is_secret(decoded: str) -> bool:
        return _redact_secret_matches_in_text(
            decoded,
            field_path=field_path,
            findings=findings,
            ignore_placeholder=False,
        )[1]

    sanitized, encoded_hit = redact_encoded_secret_tokens(sanitized, _decoded_is_secret)
    secret_hit = secret_hit or encoded_hit
    for layer in dict.fromkeys(decoded_layers):
        if layer == sanitized:
            continue
        layer_redacted, layer_enc_hit = redact_encoded_secret_tokens(layer, _decoded_is_secret)
        if layer_enc_hit:
            secret_hit = True
            sanitized = layer_redacted
    return sanitized, secret_hit


def redact_core_secrets(
    text: str,
    *,
    canary_tokens: tuple[str, ...] = (),
    extra_redactor: Callable[[str], str] | None = None,
) -> str:
    """
    Redact canary tokens (raw, tag-obfuscated, NFKC, percent-encoded, escape-decoded, hex, decimal,
    Base32, Base64, reversed, interleaved) and all 13 known credential patterns (raw, normalized, 1x/2x
    percent-decoded, escaped, and encoded). High-entropy strings without a rule/canary match stay intact.
    """
    sanitized = text
    for canary in canary_tokens:
        if canary:
            sanitized, _ = redact_canary_in_text(sanitized, canary)

    scratch_findings: list[ScanFinding] = []
    if sanitized == "[REDACTED_CANARY]" and text != "[REDACTED_CANARY]":
        # If an encoded canary collapsed the whole string to [REDACTED_CANARY], keep that stronger mask
        # while still honoring any extra_redactor if configured.
        if extra_redactor is not None:
            sanitized = extra_redactor(sanitized)
        return sanitized

    sanitized, _ = _scan_secrets_all_layers(
        sanitized,
        field_path="$",
        findings=scratch_findings,
    )
    if extra_redactor is not None:
        sanitized = extra_redactor(sanitized)
    return sanitized
