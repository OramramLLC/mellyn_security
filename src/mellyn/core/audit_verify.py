"""
Universal hash-chain and schema verifier for `v2`, `v1_airlock`, `v1_gateway`, and empty ledgers.

Imports ONLY the Python standard library, `mellyn.core.audit_storage`, `mellyn.core.normalize`, and
`mellyn.core.strict_input`. `mellyn.core.schemas` (Pydantic) is imported lazily inside `_to_ledger_verification`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import time
from collections.abc import Callable, Sequence
from contextlib import nullcontext
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from mellyn.core.audit_signing import (
    CoreLedgerSignature,
    LedgerCheckpoint,
    LedgerVerifier,
    verify_checkpoint_signature,
    verify_entry_signature,
)
from mellyn.core.audit_storage import (
    GENESIS_PREV_HASH,
    LEDGER_SCHEMA_VERSION,
    LEDGER_SOURCES,
    LedgerAnchor,
    LedgerIntegrityError,
    discover_ledger_segments,
    encode_ledger_line,
    is_link_or_junction,
    ledger_snapshot_lock,
    ledger_state_fingerprint,
    read_regular_file_nofollow,
    rotation_marker_path_for,
    split_audit_lines,
)
from mellyn.core.normalize import (
    canonical_json_bytes,
    has_invisible_unicode,
    sha256_canonical,
)
from mellyn.core.strict_input import strict_json_loads

if TYPE_CHECKING:
    from mellyn.core.schemas import LedgerFormat, LedgerVerification

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_V1_CHAIN_FIELDS = ("seq", "prev_hash", "entry_hash")
_V2_KEYS = frozenset({"schema_version", "seq", "prev_hash", "entry_hash", "source", "event"})
_V2_KEYS_WITH_SIG = _V2_KEYS | {"sig"}
_V1_AIRLOCK_KEYS = frozenset({"seq", "prev_hash", "entry_hash", "event"})

_ZONE_EVENT_REQUIRED = frozenset(
    {
        "event_id",
        "timestamp_utc",
        "zone",
        "action",
        "verdict_allow",
        "severity",
        "rule_id",
        "reason",
        "artifact_sha256",
    }
)
_ZONE_EVENT_ALL = _ZONE_EVENT_REQUIRED | {"tool_name", "request_id", "redactions", "metadata"}
_REDACTION_RECORD_KEYS = frozenset({"kind", "rule_id", "field_path", "match_sha256"})
_REDACTION_KINDS = frozenset({"canary", "secret", "high_entropy", "blocked_pattern", "structure"})
_SEVERITIES = frozenset({"ALLOW", "INFO", "WARN", "BLOCK", "AAD_FIRE"})
_ZONES = frozenset({"core", "egress", "airlock", "ir_lab", "gateway", "authorizer"})


@dataclass(frozen=True)
class CoreLedgerVerification:
    """Result of verifying any supported audit ledger (`v2`, `v1_airlock`, `v1_gateway`, or `empty`)."""

    valid: bool
    entry_count: int
    last_seq: int | None = None
    last_hash: str | None = None
    first_invalid_seq: int | None = None
    first_invalid_line: int | None = None
    reason: str | None = None
    ledger_format: str | None = None
    sources: tuple[str, ...] = ()
    segment_count: int = 1
    end_proven: bool = False
    end_proof: str = "none"
    signed: bool = False
    signature_verified: bool = False
    sealed: bool = False
    key_id: str | None = None


def _check_json_finite(value: object) -> bool:
    stack: list[object] = [value]
    while stack:
        node = stack.pop()
        if node is None or isinstance(node, bool | int | str):
            continue
        if isinstance(node, float):
            if not math.isfinite(node):
                return False
            continue
        if isinstance(node, list):
            stack.extend(node)
            continue
        if isinstance(node, dict):
            for k, v in node.items():
                if not isinstance(k, str):
                    return False
                stack.append(v)
            continue
        return False
    return True


def _validate_zone_event_dict(event: dict[str, Any]) -> str | None:
    """Validate strict `ZoneEvent` structure in stdlib without requiring Pydantic."""
    keys = event.keys()
    if not (_ZONE_EVENT_REQUIRED <= keys):
        return "ZoneEvent is missing required field(s)."
    extra = keys - _ZONE_EVENT_ALL
    if extra:
        return f"ZoneEvent contains unexpected field(s): {', '.join(sorted(extra))}."

    for req_str in ("event_id", "timestamp_utc", "action", "rule_id", "reason"):
        val = event[req_str]
        if not isinstance(val, str) or not val:
            return f"ZoneEvent field '{req_str}' must be a non-empty string."

    if event["zone"] not in _ZONES:
        return f"Invalid ZoneEvent zone: {event['zone']!r}."
    if not isinstance(event["verdict_allow"], bool):
        return "ZoneEvent verdict_allow must be a strict boolean."
    if event["severity"] not in _SEVERITIES:
        return f"Invalid ZoneEvent severity: {event['severity']!r}."
    if event["severity"] in ("BLOCK", "AAD_FIRE") and event["verdict_allow"]:
        return f"Severity {event['severity']!r} cannot coexist with verdict_allow=True."

    art_sha = event["artifact_sha256"]
    if not isinstance(art_sha, str) or _SHA256_HEX_RE.fullmatch(art_sha) is None:
        return "ZoneEvent artifact_sha256 must be a 64-character lowercase hex digest."

    tool_name = event.get("tool_name")
    if "tool_name" in event and tool_name is not None and not isinstance(tool_name, str):
        return "ZoneEvent tool_name must be a string or null."

    req_id = event.get("request_id")
    if "request_id" in event and req_id is not None:
        if isinstance(req_id, bool) or not isinstance(req_id, int | str):
            return "ZoneEvent request_id must be int, str, or null."

    if "redactions" in event:
        redactions = event["redactions"]
        if not isinstance(redactions, list):
            return "ZoneEvent redactions must be a list."
        for item in redactions:
            if not isinstance(item, dict) or item.keys() != _REDACTION_RECORD_KEYS:
                return "ZoneEvent redaction entry has invalid schema."
            if item["kind"] not in _REDACTION_KINDS:
                return f"ZoneEvent redaction kind invalid: {item['kind']!r}."
            if not isinstance(item["rule_id"], str) or not item["rule_id"]:
                return "ZoneEvent redaction rule_id must be a non-empty string."
            if not isinstance(item["field_path"], str) or not item["field_path"]:
                return "ZoneEvent redaction field_path must be a non-empty string."
            match_sha = item["match_sha256"]
            if not isinstance(match_sha, str) or _SHA256_HEX_RE.fullmatch(match_sha) is None:
                return "ZoneEvent redaction match_sha256 must be a 64-char lowercase hex digest."

    if "metadata" in event:
        meta = event["metadata"]
        if not isinstance(meta, dict) or not _check_json_finite(meta):
            return "ZoneEvent metadata must be a strict finite JSON object."

    return None


def _is_valid_anchor(anchor: LedgerAnchor) -> bool:
    return (
        isinstance(anchor, tuple)
        and len(anchor) == 2
        and not isinstance(anchor[0], bool)
        and isinstance(anchor[0], int)
        and anchor[0] >= 0
        and isinstance(anchor[1], str)
        and _SHA256_HEX_RE.fullmatch(anchor[1]) is not None
    )


def _fail_verification(
    *,
    entry_count: int,
    last_seq: int | None,
    last_hash: str | None,
    first_invalid_seq: int | None,
    first_invalid_line: int | None,
    reason: str,
    ledger_format: str | None = None,
    segment_count: int = 1,
) -> CoreLedgerVerification:
    return CoreLedgerVerification(
        valid=False,
        entry_count=entry_count,
        last_seq=last_seq,
        last_hash=last_hash,
        first_invalid_seq=first_invalid_seq,
        first_invalid_line=first_invalid_line,
        reason=reason,
        ledger_format=ledger_format,
        segment_count=segment_count,
    )


def _classify_line_format(obj: dict[str, Any]) -> tuple[str | None, str | None]:
    if "schema_version" in obj:
        sv = obj["schema_version"]
        if isinstance(sv, bool) or sv != LEDGER_SCHEMA_VERSION:
            return None, f"Unsupported ledger schema_version: {sv!r}."
        return "v2", None
    if "event" in obj:
        return "v1_airlock", None
    if any(field in obj for field in _V1_CHAIN_FIELDS):
        return "v1_gateway", None
    return "pre_chain", None


def _validate_seal_event_metadata(
    event: dict[str, Any],
    *,
    seq: int,
    prev_hash: str,
) -> tuple[bool, str | None]:
    """Validate `ledger_sealed` metadata when present; return `(is_seal, error_reason)`."""
    meta = event.get("metadata")
    if not isinstance(meta, dict) or meta.get("event_type") != "ledger_sealed":
        return False, None
    if seq < 1:
        return False, f"Invalid ledger_sealed entry at seq {seq}: seal requires at least one preceding entry."
    sealed_count = meta.get("sealed_entry_count")
    if isinstance(sealed_count, bool) or not isinstance(sealed_count, int) or sealed_count != seq:
        return False, f"Invalid ledger_sealed sealed_entry_count at seq {seq}: expected {seq}, got {sealed_count!r}."
    sealed_last_seq = meta.get("sealed_last_seq")
    if isinstance(sealed_last_seq, bool) or not isinstance(sealed_last_seq, int) or sealed_last_seq != seq - 1:
        return (
            False,
            f"Invalid ledger_sealed sealed_last_seq at seq {seq}: expected {seq - 1}, got {sealed_last_seq!r}.",
        )
    sealed_last_hash = meta.get("sealed_last_hash")
    if (
        not isinstance(sealed_last_hash, str)
        or _SHA256_HEX_RE.fullmatch(sealed_last_hash) is None
        or not hmac.compare_digest(sealed_last_hash, prev_hash)
    ):
        return False, f"Invalid ledger_sealed sealed_last_hash at seq {seq}: mismatch with prev_hash."
    seg_idx = meta.get("segment_index")
    if isinstance(seg_idx, bool) or not isinstance(seg_idx, int) or seg_idx < 1:
        return False, f"Invalid ledger_sealed segment_index at seq {seq}: {seg_idx!r}."
    return True, None


def _verify_v2_entry(
    obj: dict[str, Any],
    line_bytes: bytes,
    *,
    seq: int,
    prev_hash: str,
    entry_hash: str,
) -> tuple[str | None, CoreLedgerSignature | None, bool, str | None]:
    keys = obj.keys()
    if keys != _V2_KEYS and keys != _V2_KEYS_WITH_SIG:
        return None, None, False, f"Schema validation failed at seq {seq}: invalid v2 envelope fields."
    if has_invisible_unicode(obj):
        return None, None, False, f"Invalid entry structure or invisible Unicode detected at seq {seq}."
    source = obj["source"]
    if not isinstance(source, str) or source not in LEDGER_SOURCES:
        return None, None, False, f"Invalid v2 ledger source at seq {seq}: {source!r}."
    event = obj["event"]
    if not isinstance(event, dict) or not _check_json_finite(event):
        return None, None, False, f"Invalid v2 event payload at seq {seq}."
    if source == "airlock":
        err = _validate_zone_event_dict(event)
        if err is not None:
            return None, None, False, f"Schema validation failed at seq {seq}: {err}"

    is_seal, seal_err = _validate_seal_event_metadata(event, seq=seq, prev_hash=prev_hash)
    if seal_err is not None:
        return None, None, False, seal_err

    parsed_sig: CoreLedgerSignature | None = None
    if "sig" in obj:
        try:
            parsed_sig = CoreLedgerSignature.from_json_object(obj["sig"])
        except ValueError as exc:
            return None, None, False, f"Schema validation failed at seq {seq}: {exc}"

    expected_hash = sha256_canonical(
        {
            "schema_version": LEDGER_SCHEMA_VERSION,
            "seq": seq,
            "prev_hash": prev_hash,
            "source": source,
            "event": event,
        }
    )
    if not hmac.compare_digest(entry_hash, expected_hash):
        return None, None, False, f"Tampered entry content at seq {seq}: entry_hash mismatch."
    if line_bytes != encode_ledger_line(obj):
        return None, None, False, f"Non-canonical encoding / mid-log byte tampering at seq {seq}."
    return source, parsed_sig, is_seal, None


def _verify_v1_airlock_entry(
    obj: dict[str, Any],
    line_bytes: bytes,
    *,
    seq: int,
    prev_hash: str,
    entry_hash: str,
) -> str | None:
    if obj.keys() != _V1_AIRLOCK_KEYS:
        return f"Schema validation failed at seq {seq}: invalid v1 Airlock envelope fields."
    if has_invisible_unicode(obj):
        return f"Invalid entry structure or invisible Unicode detected at seq {seq}."
    event = obj["event"]
    if not isinstance(event, dict):
        return f"Schema validation failed at seq {seq}: v1 Airlock event must be a JSON object."
    err = _validate_zone_event_dict(event)
    if err is not None:
        return f"Schema validation failed at seq {seq}: {err}"

    expected_hash = sha256_canonical({"seq": seq, "prev_hash": prev_hash, "event": event})
    if not hmac.compare_digest(entry_hash, expected_hash):
        return f"Tampered entry content at seq {seq}: entry_hash mismatch."
    if line_bytes != canonical_json_bytes(obj):
        return f"Non-canonical encoding / mid-log byte tampering at seq {seq}."
    return None


def _verify_v1_gateway_entry(obj: dict[str, Any], *, line_no: int, entry_hash: str) -> str | None:
    body = {k: v for k, v in obj.items() if k != "entry_hash"}
    if not _check_json_finite(body):
        return f"Non-finite number in v1 gateway audit entry on line {line_no}."
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )
    expected_hash = hashlib.sha256(encoded).hexdigest()
    if not hmac.compare_digest(entry_hash, expected_hash):
        return f"Entry digest mismatch on line {line_no} (tampered record)."
    return None


def _compute_end_proof(
    *,
    last_seq: int | None,
    anchor: LedgerAnchor | None,
    checkpoint: LedgerCheckpoint | None,
) -> tuple[bool, str]:
    # A trailing signed `ledger_sealed` entry is not an end proof: reopening a sealed ledger appends nothing, so
    # every earlier clean shutdown leaves a validly signed seal that a truncated ledger can end on. Only state kept
    # outside the ledger (a checkpoint or an anchor) proves the tail. `sealed` is still reported on its own.
    if last_seq is None:
        return False, "empty"
    if checkpoint is not None and last_seq == checkpoint.seq:
        return True, "checkpoint"
    if anchor is not None and last_seq == anchor[0]:
        return True, "anchor"
    return False, "prefix_only"


def verify_ledger_bytes_core(
    raw_bytes: bytes,
    *,
    anchor: LedgerAnchor | None = None,
    expected_start_seq: int = 0,
    expected_prev_hash: str = GENESIS_PREV_HASH,
    allow_anchor_outside_segment: bool = False,
    require_v2: bool = False,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
    allow_unverified_signatures: bool = False,
) -> CoreLedgerVerification:
    """
    Universal single verifier over raw ledger bytes for `v2`, `v1_airlock`, `v1_gateway`, and empty logs.

    Rejects mixed formats, unchained pre-1.1 logs, blank lines, missing trailing newlines, duplicate JSON keys,
    non-finite constants, invisible Unicode (for v1 Airlock and v2), signature mismatches, and anchor/checkpoint
    mismatches. Separates chain integrity (`valid`) from tail completeness (`end_proven`, `end_proof`).
    """
    if anchor is not None and not _is_valid_anchor(anchor):
        return _fail_verification(
            entry_count=0,
            last_seq=None,
            last_hash=None,
            first_invalid_seq=0,
            first_invalid_line=1,
            reason="Ledger anchor is malformed.",
        )
    if checkpoint is not None:
        cp_err = verify_checkpoint_signature(checkpoint, verifier)
        if cp_err is not None:
            return _fail_verification(
                entry_count=0,
                last_seq=None,
                last_hash=None,
                first_invalid_seq=0,
                first_invalid_line=1,
                reason=cp_err,
            )
    if (
        isinstance(expected_start_seq, bool)
        or expected_start_seq < 0
        or _SHA256_HEX_RE.fullmatch(expected_prev_hash) is None
    ):
        return _fail_verification(
            entry_count=0,
            last_seq=None,
            last_hash=None,
            first_invalid_seq=0,
            first_invalid_line=1,
            reason="Segment verification starting sequence or prev_hash is malformed.",
        )

    if not raw_bytes:
        if anchor is not None and not allow_anchor_outside_segment:
            return _fail_verification(
                entry_count=0,
                last_seq=None,
                last_hash=None,
                first_invalid_seq=0,
                first_invalid_line=1,
                reason=f"Audit ledger is empty but anchor expects seq {anchor[0]} (truncated).",
                ledger_format="empty",
            )
        if checkpoint is not None and not allow_anchor_outside_segment:
            return _fail_verification(
                entry_count=0,
                last_seq=None,
                last_hash=None,
                first_invalid_seq=0,
                first_invalid_line=1,
                reason=f"Audit ledger is empty but checkpoint expects seq {checkpoint.seq} (truncated).",
                ledger_format="empty",
            )
        return CoreLedgerVerification(
            valid=True,
            entry_count=0,
            last_seq=None,
            last_hash=None,
            ledger_format="empty",
            end_proven=False,
            end_proof="empty",
        )

    has_trailing_nl = raw_bytes.endswith(b"\n")
    lines = raw_bytes[:-1].split(b"\n") if has_trailing_nl else raw_bytes.split(b"\n")

    expected_prev = expected_prev_hash
    last_hash: str | None = expected_prev_hash if expected_start_seq > 0 else None
    detected_format: str | None = None
    seen_sources: set[str] = set()
    count = 0
    ledger_signed: bool | None = None
    seen_kid: str | None = None
    all_sigs_verified = True
    last_entry_is_seal = False

    def _fail_line(seq_idx: int, line_no: int, reason: str, *, fmt: str | None = None) -> CoreLedgerVerification:
        return _fail_verification(
            entry_count=count,
            last_seq=seq_idx - 1 if seq_idx > 0 else None,
            last_hash=last_hash,
            first_invalid_seq=seq_idx,
            first_invalid_line=line_no,
            reason=reason,
            ledger_format=detected_format if fmt is None else fmt,
        )

    for line_idx, line_bytes in enumerate(lines):
        expected_seq = expected_start_seq + line_idx
        line_no = line_idx + 1

        if not line_bytes or line_bytes == b"\r":
            return _fail_line(expected_seq, line_no, f"Blank line encountered at seq {expected_seq}.")

        parse_bytes = line_bytes[:-1] if line_bytes.endswith(b"\r") else line_bytes
        try:
            decoded_text = parse_bytes.decode("utf-8")
            parsed_obj = strict_json_loads(decoded_text)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            return _fail_line(
                expected_seq, line_no, f"Malformed JSON or duplicate key at line {line_no} (seq {expected_seq}): {exc}"
            )

        if not isinstance(parsed_obj, dict):
            return _fail_line(
                expected_seq, line_no, f"Audit entry on line {line_no} (seq {expected_seq}) is not a JSON object."
            )

        line_format, fmt_err = _classify_line_format(parsed_obj)
        if fmt_err is not None or line_format is None:
            return _fail_line(expected_seq, line_no, fmt_err or f"Unrecognized ledger format at seq {expected_seq}.")

        if line_format == "pre_chain":
            return _fail_line(
                expected_seq,
                line_no,
                f"Unchained pre-1.1 audit record encountered at line {line_no} (seq {expected_seq}).",
                fmt="pre_chain" if detected_format is None else detected_format,
            )
        if require_v2 and line_format != "v2":
            return _fail_line(
                expected_seq,
                line_no,
                f"Expected v2 segmented ledger format at line {line_no} (seq {expected_seq}), found {line_format!r}.",
            )

        if detected_format is None:
            detected_format = line_format
        elif line_format != detected_format:
            return _fail_line(
                expected_seq,
                line_no,
                f"Mixed ledger formats at line {line_no} (seq {expected_seq}): "
                f"expected {detected_format!r}, found {line_format!r}.",
            )

        seq = parsed_obj.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq != expected_seq:
            if (
                expected_start_seq == 0
                and line_idx == 0
                and isinstance(seq, int)
                and not isinstance(seq, bool)
                and seq > 0
            ):
                event_obj = parsed_obj.get("event")
                meta = event_obj.get("metadata") if isinstance(event_obj, dict) else None
                if isinstance(meta, dict) and meta.get("event_type") == "ledger_segment_rotated":
                    prev_seg = meta.get("prev_segment")
                    return _fail_line(
                        expected_seq,
                        line_no,
                        f"Missing predecessor segment {prev_seg!r}: standalone continuation segment starts at "
                        f"seq {seq} instead of 0.",
                    )
            return _fail_line(
                expected_seq, line_no, f"Sequence mismatch at line {line_no} (index {expected_seq}): found seq {seq!r}."
            )

        prev_hash = parsed_obj.get("prev_hash")
        if (
            not isinstance(prev_hash, str)
            or _SHA256_HEX_RE.fullmatch(prev_hash) is None
            or not hmac.compare_digest(prev_hash, expected_prev)
        ):
            return _fail_line(
                expected_seq, line_no, f"Hash chain break at line {line_no} (seq {expected_seq}): prev_hash mismatch."
            )

        entry_hash = parsed_obj.get("entry_hash")
        if not isinstance(entry_hash, str) or _SHA256_HEX_RE.fullmatch(entry_hash) is None:
            return _fail_line(expected_seq, line_no, f"Malformed entry_hash at line {line_no} (seq {expected_seq}).")

        entry_sig: CoreLedgerSignature | None = None
        entry_is_seal = False
        try:
            if line_format == "v2":
                entry_source, entry_sig, entry_is_seal, verify_err = _verify_v2_entry(
                    parsed_obj,
                    parse_bytes,
                    seq=seq,
                    prev_hash=prev_hash,
                    entry_hash=entry_hash,
                )
                if verify_err is not None or entry_source is None:
                    return _fail_line(expected_seq, line_no, verify_err or f"Invalid v2 entry at seq {expected_seq}.")
                seen_sources.add(entry_source)
                has_sig = entry_sig is not None
                if ledger_signed is None:
                    ledger_signed = has_sig
                elif has_sig != ledger_signed:
                    return _fail_line(
                        expected_seq,
                        line_no,
                        f"Mixed signed and unsigned ledger entries at line {line_no} (seq {expected_seq}).",
                    )
                if entry_sig is not None:
                    if seen_kid is None:
                        seen_kid = entry_sig.kid
                    elif entry_sig.kid != seen_kid:
                        return _fail_line(
                            expected_seq,
                            line_no,
                            f"Mixed signing key IDs at line {line_no} (seq {expected_seq}): "
                            f"expected {seen_kid!r}, found {entry_sig.kid!r}.",
                        )
                    if verifier is None:
                        if not allow_unverified_signatures:
                            return _fail_line(
                                expected_seq,
                                line_no,
                                f"Ledger entry at seq {expected_seq} is signed (alg={entry_sig.alg!r}, "
                                f"kid={entry_sig.kid!r}) but no verification key was supplied.",
                            )
                        all_sigs_verified = False
                    else:
                        sig_err = verify_entry_signature(
                            verifier,
                            entry_sig,
                            schema_version=LEDGER_SCHEMA_VERSION,
                            seq=seq,
                            prev_hash=prev_hash,
                            entry_hash=entry_hash,
                            source=entry_source,
                        )
                        if sig_err is not None:
                            return _fail_line(expected_seq, line_no, sig_err)
                else:
                    all_sigs_verified = False
                    if verifier is not None or require_signed:
                        return _fail_line(
                            expected_seq,
                            line_no,
                            f"Unsigned ledger entry at line {line_no} (seq {expected_seq}) rejected: "
                            "signed entries are required.",
                        )
            elif line_format == "v1_airlock":
                if verifier is not None or require_signed:
                    return _fail_line(
                        expected_seq,
                        line_no,
                        f"Unsigned v1_airlock entry at line {line_no} (seq {expected_seq}) rejected: "
                        "signed entries are required.",
                    )
                ledger_signed = False
                all_sigs_verified = False
                verify_err = _verify_v1_airlock_entry(
                    parsed_obj,
                    parse_bytes,
                    seq=seq,
                    prev_hash=prev_hash,
                    entry_hash=entry_hash,
                )
                if verify_err is not None:
                    return _fail_line(expected_seq, line_no, verify_err)
                seen_sources.add("airlock")
            else:
                if verifier is not None or require_signed:
                    return _fail_line(
                        expected_seq,
                        line_no,
                        f"Unsigned v1_gateway entry at line {line_no} (seq {expected_seq}) rejected: "
                        "signed entries are required.",
                    )
                ledger_signed = False
                all_sigs_verified = False
                verify_err = _verify_v1_gateway_entry(parsed_obj, line_no=line_no, entry_hash=entry_hash)
                if verify_err is not None:
                    return _fail_line(expected_seq, line_no, verify_err)
                seen_sources.add("gateway")
        except (RecursionError, ValueError, TypeError) as exc:
            return _fail_line(
                expected_seq,
                line_no,
                f"Audit entry at line {line_no} (seq {expected_seq}) failed canonical check: {exc}",
            )

        if anchor is not None and seq == anchor[0] and not hmac.compare_digest(entry_hash, anchor[1]):
            return _fail_line(
                expected_seq,
                line_no,
                f"Entry at anchored seq {expected_seq} does not match the anchor hash (ledger rewritten).",
            )
        if checkpoint is not None and seq == checkpoint.seq:
            if not hmac.compare_digest(entry_hash, checkpoint.entry_hash):
                return _fail_line(
                    expected_seq,
                    line_no,
                    f"Entry at checkpoint seq {expected_seq} does not match the checkpoint hash (ledger rewritten).",
                )
            if checkpoint.sealed and not entry_is_seal:
                return _fail_line(
                    expected_seq,
                    line_no,
                    f"Checkpoint at seq {expected_seq} expects a sealed ledger entry, but entry is not a seal.",
                )

        last_entry_is_seal = entry_is_seal
        expected_prev = entry_hash
        last_hash = entry_hash
        count += 1

    end_seq_plus_one = expected_start_seq + count
    if not has_trailing_nl:
        return _fail_verification(
            entry_count=count,
            last_seq=end_seq_plus_one - 1 if count else (expected_start_seq - 1 if expected_start_seq > 0 else None),
            last_hash=last_hash,
            first_invalid_seq=max(expected_start_seq, end_seq_plus_one - 1),
            first_invalid_line=max(1, count),
            reason="Audit ledger is truncated (missing trailing newline).",
            ledger_format=detected_format,
        )

    if anchor is not None and not allow_anchor_outside_segment and end_seq_plus_one <= anchor[0]:
        return _fail_verification(
            entry_count=count,
            last_seq=end_seq_plus_one - 1 if count else (expected_start_seq - 1 if expected_start_seq > 0 else None),
            last_hash=last_hash,
            first_invalid_seq=end_seq_plus_one,
            first_invalid_line=count + 1,
            reason=f"Audit ledger ends at {end_seq_plus_one} entries but anchor expects seq {anchor[0]} (truncated).",
            ledger_format=detected_format,
        )

    if checkpoint is not None and not allow_anchor_outside_segment and end_seq_plus_one <= checkpoint.seq:
        return _fail_verification(
            entry_count=count,
            last_seq=end_seq_plus_one - 1 if count else (expected_start_seq - 1 if expected_start_seq > 0 else None),
            last_hash=last_hash,
            first_invalid_seq=end_seq_plus_one,
            first_invalid_line=count + 1,
            reason=(
                f"Audit ledger ends at {end_seq_plus_one} entries but checkpoint expects seq "
                f"{checkpoint.seq} (truncated)."
            ),
            ledger_format=detected_format,
        )

    final_last_seq = end_seq_plus_one - 1 if count else None
    is_signed = bool(ledger_signed)
    sig_verified = is_signed and all_sigs_verified and verifier is not None
    end_proven, end_proof = _compute_end_proof(
        last_seq=final_last_seq,
        anchor=anchor,
        checkpoint=checkpoint,
    )

    return CoreLedgerVerification(
        valid=True,
        entry_count=count,
        last_seq=final_last_seq,
        last_hash=last_hash,
        first_invalid_seq=None,
        first_invalid_line=None,
        reason=None,
        ledger_format=detected_format,
        sources=tuple(sorted(seen_sources)),
        end_proven=end_proven,
        end_proof=end_proof,
        signed=is_signed,
        signature_verified=sig_verified,
        sealed=last_entry_is_seal,
        key_id=seen_kid,
    )


def _verify_segment_continuation_header(
    raw_bytes: bytes,
    *,
    seg_path: Path,
    seg_index: int,
    prev_seg_name: str,
    prev_seg_index: int,
    prev_seg_last_seq: int,
    prev_seg_last_hash: str,
    prev_seg_sha256: str,
) -> str | None:
    """Verify the first entry of a continuation segment pins the prior segment's seq, hash, and file digest."""
    first_nl = raw_bytes.find(b"\n")
    first_line = raw_bytes[:first_nl] if first_nl >= 0 else raw_bytes
    if first_line.endswith(b"\r"):
        first_line = first_line[:-1]
    try:
        parsed = strict_json_loads(first_line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        return f"Continuation header in segment '{seg_path.name}' could not be parsed: {exc}"
    if not isinstance(parsed, dict):
        return f"Continuation header in segment '{seg_path.name}' is not a JSON object."
    event = parsed.get("event")
    if not isinstance(event, dict):
        return f"Continuation header in segment '{seg_path.name}' is missing event payload."
    meta = event.get("metadata")
    if not isinstance(meta, dict):
        return f"Continuation header in segment '{seg_path.name}' is missing rotation metadata."

    if meta.get("event_type") != "ledger_segment_rotated":
        return (
            f"Segment '{seg_path.name}' must begin with a 'ledger_segment_rotated' continuation record "
            f"(found {meta.get('event_type')!r})."
        )
    rec_seg_index = meta.get("segment_index")
    if isinstance(rec_seg_index, bool) or rec_seg_index != seg_index:
        return f"Segment '{seg_path.name}' continuation header declares wrong segment_index {rec_seg_index!r}."
    if meta.get("prev_segment") != prev_seg_name:
        return (
            f"Segment '{seg_path.name}' references predecessor {meta.get('prev_segment')!r} "
            f"instead of '{prev_seg_name}'."
        )
    rec_prev_idx = meta.get("prev_segment_index")
    if isinstance(rec_prev_idx, bool) or rec_prev_idx != prev_seg_index:
        return f"Segment '{seg_path.name}' declares wrong prev_segment_index {rec_prev_idx!r}."
    rec_prev_seq = meta.get("prev_segment_last_seq")
    if isinstance(rec_prev_seq, bool) or rec_prev_seq != prev_seg_last_seq:
        return f"Segment '{seg_path.name}' declares wrong prev_segment_last_seq {rec_prev_seq!r}."
    rec_prev_hash = meta.get("prev_segment_last_hash")
    if not isinstance(rec_prev_hash, str) or not hmac.compare_digest(rec_prev_hash, prev_seg_last_hash):
        return f"Segment '{seg_path.name}' prev_segment_last_hash mismatch (predecessor rewritten)."
    rec_prev_sha = meta.get("prev_segment_sha256")
    if not isinstance(rec_prev_sha, str) or not hmac.compare_digest(rec_prev_sha, prev_seg_sha256):
        return f"Segment '{seg_path.name}' prev_segment_sha256 mismatch (predecessor bytes altered)."
    return None


def _verify_segment_sequence_core(
    paths: Sequence[Path],
    *,
    anchor: LedgerAnchor | None = None,
    allow_anchor_outside_segment: bool = False,
    read_fn: Callable[[Path], bytes] = read_regular_file_nofollow,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
    allow_unverified_signatures: bool = False,
) -> tuple[CoreLedgerVerification, bytes | None, str | None]:
    """Verify a non-empty contiguous list of v2 segment files (`seg_1`, ..., `seg_k`) end-to-end."""
    if anchor is not None and not _is_valid_anchor(anchor):
        return (
            _fail_verification(
                entry_count=0,
                last_seq=None,
                last_hash=None,
                first_invalid_seq=0,
                first_invalid_line=1,
                reason="Ledger anchor is malformed.",
            ),
            None,
            None,
        )
    if checkpoint is not None:
        cp_err = verify_checkpoint_signature(checkpoint, verifier)
        if cp_err is not None:
            return (
                _fail_verification(
                    entry_count=0,
                    last_seq=None,
                    last_hash=None,
                    first_invalid_seq=0,
                    first_invalid_line=1,
                    reason=cp_err,
                ),
                None,
                None,
            )

    chunks: list[bytes] = []
    seen_sources: set[str] = set()
    total_count = 0
    expected_prev = GENESIS_PREV_HASH
    last_seq: int | None = None
    last_hash: str | None = None
    prev_seg_name: str | None = None
    prev_seg_sha256: str | None = None
    first_seg_signed: bool | None = None
    first_seg_kid: str | None = None
    all_sigs_verified = True
    last_seg_sealed = False

    for seg_index, seg_path in enumerate(paths, start=1):
        if is_link_or_junction(seg_path) or is_link_or_junction(seg_path.parent):
            return (
                _fail_verification(
                    entry_count=total_count,
                    last_seq=last_seq,
                    last_hash=last_hash,
                    first_invalid_seq=total_count,
                    first_invalid_line=1,
                    reason=f"Refusing symlink audit ledger segment '{seg_path}'.",
                    segment_count=seg_index,
                ),
                None,
                None,
            )
        try:
            raw = read_fn(seg_path)
        except OSError as exc:
            return (
                _fail_verification(
                    entry_count=total_count,
                    last_seq=last_seq,
                    last_hash=last_hash,
                    first_invalid_seq=total_count,
                    first_invalid_line=1,
                    reason=f"Could not read audit ledger segment '{seg_path}': {exc}",
                    segment_count=seg_index,
                ),
                None,
                None,
            )
        if not raw:
            return (
                _fail_verification(
                    entry_count=total_count,
                    last_seq=last_seq,
                    last_hash=last_hash,
                    first_invalid_seq=total_count,
                    first_invalid_line=1,
                    reason=f"Audit ledger segment '{seg_path.name}' is empty (truncated).",
                    ledger_format="v2" if total_count > 0 else "empty",
                    segment_count=seg_index,
                ),
                None,
                None,
            )

        seg_res = verify_ledger_bytes_core(
            raw,
            anchor=anchor,
            expected_start_seq=total_count,
            expected_prev_hash=expected_prev,
            allow_anchor_outside_segment=True,
            require_v2=True,
            verifier=verifier,
            checkpoint=checkpoint,
            require_signed=require_signed,
            allow_unverified_signatures=allow_unverified_signatures,
        )
        if not seg_res.valid:
            return (
                _fail_verification(
                    entry_count=total_count + seg_res.entry_count,
                    last_seq=seg_res.last_seq if seg_res.last_seq is not None else last_seq,
                    last_hash=seg_res.last_hash if seg_res.last_hash is not None else last_hash,
                    first_invalid_seq=seg_res.first_invalid_seq,
                    first_invalid_line=seg_res.first_invalid_line,
                    reason=f"In segment '{seg_path.name}': {seg_res.reason}",
                    ledger_format=seg_res.ledger_format or ("v2" if total_count > 0 else None),
                    segment_count=seg_index,
                ),
                None,
                None,
            )

        if first_seg_signed is None:
            first_seg_signed = seg_res.signed
        elif seg_res.signed != first_seg_signed:
            return (
                _fail_verification(
                    entry_count=total_count,
                    last_seq=last_seq,
                    last_hash=last_hash,
                    first_invalid_seq=total_count,
                    first_invalid_line=1,
                    reason=f"Mixed signed and unsigned ledger segments at '{seg_path.name}'.",
                    ledger_format="v2",
                    segment_count=seg_index,
                ),
                None,
                None,
            )
        if seg_res.key_id is not None:
            if first_seg_kid is None:
                first_seg_kid = seg_res.key_id
            elif seg_res.key_id != first_seg_kid:
                return (
                    _fail_verification(
                        entry_count=total_count,
                        last_seq=last_seq,
                        last_hash=last_hash,
                        first_invalid_seq=total_count,
                        first_invalid_line=1,
                        reason=f"Mixed signing key IDs across ledger segments at '{seg_path.name}'.",
                        ledger_format="v2",
                        segment_count=seg_index,
                    ),
                    None,
                    None,
                )
        all_sigs_verified = all_sigs_verified and seg_res.signature_verified

        if seg_index >= 2:
            if prev_seg_name is None or last_seq is None or last_hash is None or prev_seg_sha256 is None:
                return (
                    _fail_verification(
                        entry_count=total_count,
                        last_seq=last_seq,
                        last_hash=last_hash,
                        first_invalid_seq=total_count,
                        first_invalid_line=1,
                        reason=f"Missing predecessor state before segment '{seg_path.name}'.",
                        ledger_format="v2",
                        segment_count=seg_index,
                    ),
                    None,
                    None,
                )
            header_err = _verify_segment_continuation_header(
                raw,
                seg_path=seg_path,
                seg_index=seg_index,
                prev_seg_name=prev_seg_name,
                prev_seg_index=seg_index - 1,
                prev_seg_last_seq=last_seq,
                prev_seg_last_hash=last_hash,
                prev_seg_sha256=prev_seg_sha256,
            )
            if header_err is not None:
                return (
                    _fail_verification(
                        entry_count=total_count,
                        last_seq=last_seq,
                        last_hash=last_hash,
                        first_invalid_seq=total_count,
                        first_invalid_line=1,
                        reason=header_err,
                        ledger_format="v2",
                        segment_count=seg_index,
                    ),
                    None,
                    None,
                )

        if seg_res.last_hash is None or seg_res.last_seq is None:
            return (
                _fail_verification(
                    entry_count=total_count,
                    last_seq=last_seq,
                    last_hash=last_hash,
                    first_invalid_seq=total_count,
                    first_invalid_line=1,
                    reason=f"Segment '{seg_path.name}' produced empty verification tail.",
                    ledger_format="v2",
                    segment_count=seg_index,
                ),
                None,
                None,
            )
        chunks.append(raw)
        seen_sources.update(seg_res.sources)
        total_count += seg_res.entry_count
        last_seq = seg_res.last_seq
        last_hash = seg_res.last_hash
        last_seg_sealed = seg_res.sealed
        expected_prev = seg_res.last_hash
        prev_seg_name = seg_path.name
        prev_seg_sha256 = hashlib.sha256(raw).hexdigest()

    if anchor is not None and not allow_anchor_outside_segment and total_count <= anchor[0]:
        return (
            _fail_verification(
                entry_count=total_count,
                last_seq=last_seq,
                last_hash=last_hash,
                first_invalid_seq=total_count,
                first_invalid_line=1,
                reason=f"Audit ledger ends at {total_count} entries but anchor expects seq {anchor[0]} (truncated).",
                ledger_format="v2",
                segment_count=len(paths),
            ),
            None,
            None,
        )

    if checkpoint is not None and not allow_anchor_outside_segment and total_count <= checkpoint.seq:
        return (
            _fail_verification(
                entry_count=total_count,
                last_seq=last_seq,
                last_hash=last_hash,
                first_invalid_seq=total_count,
                first_invalid_line=1,
                reason=(
                    f"Audit ledger ends at {total_count} entries but checkpoint expects seq "
                    f"{checkpoint.seq} (truncated)."
                ),
                ledger_format="v2",
                segment_count=len(paths),
            ),
            None,
            None,
        )

    is_signed = bool(first_seg_signed)
    sig_verified = is_signed and all_sigs_verified and verifier is not None
    end_proven, end_proof = _compute_end_proof(
        last_seq=last_seq,
        anchor=anchor,
        checkpoint=checkpoint,
    )

    return (
        CoreLedgerVerification(
            valid=True,
            entry_count=total_count,
            last_seq=last_seq,
            last_hash=last_hash,
            first_invalid_seq=None,
            first_invalid_line=None,
            reason=None,
            ledger_format="v2",
            sources=tuple(sorted(seen_sources)),
            segment_count=len(paths),
            end_proven=end_proven,
            end_proof=end_proof,
            signed=is_signed,
            signature_verified=sig_verified,
            sealed=last_seg_sealed,
            key_id=first_seg_kid,
        ),
        b"".join(chunks),
        prev_seg_sha256,
    )


def verify_archived_segments_core(
    archived: Sequence[Path],
    *,
    anchor: LedgerAnchor | None = None,
    allow_anchor_outside_segment: bool = False,
    read_fn: Callable[[Path], bytes] = read_regular_file_nofollow,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
    allow_unverified_signatures: bool = False,
) -> tuple[CoreLedgerVerification, bytes | None, str | None]:
    """Verify contiguous archived ledger segments (`seg-000001`, ..., `seg-NNNNNN`) prior to the active file."""
    if not archived:
        return (
            _fail_verification(
                entry_count=0,
                last_seq=None,
                last_hash=None,
                first_invalid_seq=0,
                first_invalid_line=1,
                reason="No archived audit ledger segments supplied.",
            ),
            None,
            None,
        )
    return _verify_segment_sequence_core(
        archived,
        anchor=anchor,
        allow_anchor_outside_segment=allow_anchor_outside_segment,
        read_fn=read_fn,
        verifier=verifier,
        checkpoint=checkpoint,
        require_signed=require_signed,
        allow_unverified_signatures=allow_unverified_signatures,
    )


_SETTLE_MAX_ATTEMPTS = 8
_SETTLE_ROTATION_WAIT_SECONDS = 1.0
_SETTLE_POLL_SECONDS = 0.01


def read_and_verify_ledger_chain_core(
    path: Path,
    *,
    anchor: LedgerAnchor | None = None,
    read_fn: Callable[[Path], bytes] = read_regular_file_nofollow,
    settle: bool = True,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
    allow_unverified_signatures: bool = False,
) -> tuple[CoreLedgerVerification, bytes | None]:
    """
    Read and verify an audit ledger via `O_NOFOLLOW`, automatically following contiguous rotated `.seg-NNNNNN`
    predecessors when present. Refuses symlinks, gaps, tampered segments, or truncated active ledgers fail-closed.

    A live writer can append or rotate segments while this reads, and a read that straddles a rotation sees an
    inconsistent set of files. With `settle=True` (the default) the segment listing and the active file are read
    under the writer's append lock when it can be taken read-only (see `ledger_snapshot_lock`), which closes that
    window; when it cannot, a failed verification is repeated if the files changed during the read, or while a
    rotation marker shows a rotation in progress (bounded by `_SETTLE_MAX_ATTEMPTS` and
    `_SETTLE_ROTATION_WAIT_SECONDS`). A valid result is never retried, and every retry is a complete verification, so
    a tampered ledger still fails. Writers already hold the append lock and must pass `settle=False`.
    """
    if not settle:
        return _read_and_verify_ledger_chain_once(
            path,
            anchor=anchor,
            read_fn=read_fn,
            snapshot_lock=False,
            verifier=verifier,
            checkpoint=checkpoint,
            require_signed=require_signed,
            allow_unverified_signatures=allow_unverified_signatures,
        )
    marker_path = rotation_marker_path_for(path)
    rotation_deadline = time.monotonic() + _SETTLE_ROTATION_WAIT_SECONDS
    attempt = 0
    while True:
        attempt += 1
        before = ledger_state_fingerprint(path)
        res, data = _read_and_verify_ledger_chain_once(
            path,
            anchor=anchor,
            read_fn=read_fn,
            snapshot_lock=True,
            verifier=verifier,
            checkpoint=checkpoint,
            require_signed=require_signed,
            allow_unverified_signatures=allow_unverified_signatures,
        )
        if res.valid:
            return res, data
        changed = ledger_state_fingerprint(path) != before
        rotating = os.path.lexists(marker_path)
        if attempt == _SETTLE_MAX_ATTEMPTS or not (changed or rotating):
            break
        if not changed:
            if time.monotonic() >= rotation_deadline:
                break
            time.sleep(_SETTLE_POLL_SECONDS)
    if os.path.lexists(marker_path):
        res = replace(
            res,
            reason=(
                f"{res.reason} (a segment rotation is in progress or was interrupted: retry, or reopen the ledger "
                "writer to complete it)"
            ),
        )
    return res, data


def _read_and_verify_ledger_chain_once(
    path: Path,
    *,
    anchor: LedgerAnchor | None,
    read_fn: Callable[[Path], bytes],
    snapshot_lock: bool,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
    allow_unverified_signatures: bool = False,
) -> tuple[CoreLedgerVerification, bytes | None]:

    def _fail_init(reason: str) -> tuple[CoreLedgerVerification, bytes | None]:
        return (
            _fail_verification(
                entry_count=0,
                last_seq=None,
                last_hash=None,
                first_invalid_seq=0,
                first_invalid_line=1,
                reason=reason,
            ),
            None,
        )

    if anchor is not None and not _is_valid_anchor(anchor):
        return _fail_init("Ledger anchor is malformed.")
    if checkpoint is not None:
        cp_err = verify_checkpoint_signature(checkpoint, verifier)
        if cp_err is not None:
            return _fail_init(cp_err)
    if is_link_or_junction(path) or is_link_or_junction(path.parent):
        return _fail_init(f"Refusing symlink audit ledger path '{path}'.")

    # List the segments and read the active file together, under the writer's append lock when we can take it:
    # archived segments never change, so this pair is the only part a concurrent append or rotation can tear, and
    # the (possibly large) segments are then read and verified without holding the writer up.
    with ledger_snapshot_lock(path) if snapshot_lock else nullcontext(False):
        if not path.is_file():
            return _fail_init("Audit ledger does not exist.")
        try:
            archived = discover_ledger_segments(path)
        except LedgerIntegrityError as exc:
            return _fail_init(str(exc))
        try:
            active_raw = read_fn(path)
        except OSError as exc:
            return _fail_init(f"Could not read audit ledger: {exc}")

    if not archived:
        res = verify_ledger_bytes_core(
            active_raw,
            anchor=anchor,
            verifier=verifier,
            checkpoint=checkpoint,
            require_signed=require_signed,
            allow_unverified_signatures=allow_unverified_signatures,
        )
        return res, (active_raw if res.valid else None)

    def _read_snapshot(p: Path) -> bytes:  # the active file as read under the snapshot lock
        return active_raw if p == path else read_fn(p)

    chain_paths = [*archived, path]
    chain_res, combined_bytes, _ = _verify_segment_sequence_core(
        chain_paths,
        anchor=anchor,
        allow_anchor_outside_segment=False,
        read_fn=_read_snapshot,
        verifier=verifier,
        checkpoint=checkpoint,
        require_signed=require_signed,
        allow_unverified_signatures=allow_unverified_signatures,
    )
    return chain_res, (combined_bytes if chain_res.valid else None)


def verify_ledger_chain_core(
    path: Path,
    *,
    anchor: LedgerAnchor | None = None,
    settle: bool = True,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
    allow_unverified_signatures: bool = False,
) -> CoreLedgerVerification:
    """Verify an audit ledger (including any rotated `.seg-NNNNNN` predecessors) from genesis (`settle`: see above)."""
    res, _ = read_and_verify_ledger_chain_core(
        path,
        anchor=anchor,
        settle=settle,
        verifier=verifier,
        checkpoint=checkpoint,
        require_signed=require_signed,
        allow_unverified_signatures=allow_unverified_signatures,
    )
    return res


def verify_ledger_file_core(
    path: Path,
    *,
    anchor: LedgerAnchor | None = None,
    follow_segments: bool = True,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
    allow_unverified_signatures: bool = False,
) -> CoreLedgerVerification:
    """Verify an audit ledger on disk, refusing symlinks and missing files fail-closed."""

    def _fail_init(reason: str) -> CoreLedgerVerification:
        return _fail_verification(
            entry_count=0,
            last_seq=None,
            last_hash=None,
            first_invalid_seq=0,
            first_invalid_line=1,
            reason=reason,
        )

    if follow_segments:
        return verify_ledger_chain_core(
            path,
            anchor=anchor,
            verifier=verifier,
            checkpoint=checkpoint,
            require_signed=require_signed,
            allow_unverified_signatures=allow_unverified_signatures,
        )

    if anchor is not None and not _is_valid_anchor(anchor):
        return _fail_init("Ledger anchor is malformed.")
    if is_link_or_junction(path) or is_link_or_junction(path.parent):
        return _fail_init(f"Refusing symlink audit ledger path '{path}'.")
    if not path.is_file():
        return _fail_init("Audit ledger does not exist.")
    try:
        raw_bytes = read_regular_file_nofollow(path)
    except OSError as exc:
        return _fail_init(f"Could not read audit ledger: {exc}")
    return verify_ledger_bytes_core(
        raw_bytes,
        anchor=anchor,
        verifier=verifier,
        checkpoint=checkpoint,
        require_signed=require_signed,
        allow_unverified_signatures=allow_unverified_signatures,
    )


def verify_ledger_lines_core(
    lines: Sequence[str],
    *,
    anchor: LedgerAnchor | None = None,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
    allow_unverified_signatures: bool = False,
) -> CoreLedgerVerification:
    """Verify pre-split JSONL ledger lines using the single universal verifier."""
    trimmed = list(lines)
    while trimmed and not trimmed[-1].strip():
        trimmed.pop()
    if not trimmed:
        return verify_ledger_bytes_core(
            b"",
            anchor=anchor,
            verifier=verifier,
            checkpoint=checkpoint,
            require_signed=require_signed,
            allow_unverified_signatures=allow_unverified_signatures,
        )
    try:
        raw_bytes = ("\n".join(trimmed) + "\n").encode("utf-8")
    except UnicodeEncodeError as exc:
        return _fail_verification(
            entry_count=0,
            last_seq=None,
            last_hash=None,
            first_invalid_seq=0,
            first_invalid_line=1,
            reason=f"Invalid UTF-8 surrogate in audit line: {exc}",
        )
    return verify_ledger_bytes_core(
        raw_bytes,
        anchor=anchor,
        verifier=verifier,
        checkpoint=checkpoint,
        require_signed=require_signed,
        allow_unverified_signatures=allow_unverified_signatures,
    )


def is_legacy_unchained_bytes(raw_bytes: bytes) -> bool:
    """
    True only for a non-empty log written before hash chaining existed: every non-blank line is a valid
    strict JSON object with none of `schema_version`, `seq`, `prev_hash`, `entry_hash`, or `event`.
    """
    if not raw_bytes:
        return False
    try:
        lines = split_audit_lines(raw_bytes.decode("utf-8"))
    except UnicodeDecodeError:
        return False
    records = 0
    forbidden = (*_V1_CHAIN_FIELDS, "schema_version", "event")
    for raw in lines:
        stripped = raw.strip()
        if not stripped:
            continue
        try:
            obj = strict_json_loads(stripped)
        except (ValueError, json.JSONDecodeError):
            return False
        if not isinstance(obj, dict) or any(field in obj for field in forbidden):
            return False
        records += 1
    return records > 0


def _coerce_ledger_format(raw: str | None) -> LedgerFormat | None:
    if raw == "empty":
        return "empty"
    if raw == "v2":
        return "v2"
    if raw == "v1_airlock":
        return "v1_airlock"
    if raw == "v1_gateway":
        return "v1_gateway"
    if raw == "pre_chain":
        return "pre_chain"
    return None


def _coerce_end_proof(raw: str) -> Literal["anchor", "checkpoint", "signed_seal", "prefix_only", "empty", "none"]:
    if raw == "anchor":
        return "anchor"
    if raw == "checkpoint":
        return "checkpoint"
    if raw == "signed_seal":
        return "signed_seal"
    if raw == "prefix_only":
        return "prefix_only"
    if raw == "empty":
        return "empty"
    return "none"


def _to_ledger_verification(res: CoreLedgerVerification) -> LedgerVerification:
    from mellyn.core.schemas import LedgerVerification

    return LedgerVerification(
        valid=res.valid,
        entry_count=res.entry_count,
        last_seq=res.last_seq,
        last_hash=res.last_hash,
        first_invalid_seq=res.first_invalid_seq,
        reason=res.reason,
        ledger_format=_coerce_ledger_format(res.ledger_format),
        segment_count=res.segment_count,
        end_proven=res.end_proven,
        end_proof=_coerce_end_proof(res.end_proof),
        signed=res.signed,
        signature_verified=res.signature_verified,
        sealed=res.sealed,
        key_id=res.key_id,
    )


def verify_ledger_bytes(
    raw_bytes: bytes,
    *,
    anchor: LedgerAnchor | None = None,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
) -> LedgerVerification:
    """Verify ledger content already read into memory (`v2`, `v1_airlock`, `v1_gateway`, or `empty`)."""
    return _to_ledger_verification(
        verify_ledger_bytes_core(
            raw_bytes,
            anchor=anchor,
            verifier=verifier,
            checkpoint=checkpoint,
            require_signed=require_signed,
        )
    )


def verify_ledger(
    path: Path,
    *,
    anchor: LedgerAnchor | None = None,
    verifier: LedgerVerifier | None = None,
    checkpoint: LedgerCheckpoint | None = None,
    require_signed: bool = False,
) -> LedgerVerification:
    """Verify an append-only hash-chained `audit.jsonl` ledger (`v2`, `v1_airlock`, `v1_gateway`) from genesis."""
    return _to_ledger_verification(
        verify_ledger_file_core(
            path,
            anchor=anchor,
            verifier=verifier,
            checkpoint=checkpoint,
            require_signed=require_signed,
        )
    )
